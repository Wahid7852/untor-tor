"""
Live packet capture service for Tor traffic
Automatically captures Tor traffic from the system
"""
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from typing import Optional, Callable, List
import threading
import time
from datetime import datetime
from pathlib import Path
import os
from config.settings import settings


class LiveTorCapture:
    """Live packet capture for Tor traffic"""
    
    # Known Tor ports (expanded list)
    TOR_PORTS = [
        9001,   # Tor directory
        9030,   # Tor directory (alternative)
        9050,   # Tor SOCKS proxy
        9051,   # Tor control port
        443,    # HTTPS (Tor often uses this)
        80,     # HTTP (some Tor traffic)
        8443,   # Alternative HTTPS
        8080,   # Alternative HTTP proxy
        9150,   # Tor Browser SOCKS
        9151,   # Tor Browser control
    ]
    
    # Tor directory protocol ports
    TOR_DIR_PORTS = [9030, 9001]
    
    # Common Tor IP ranges (directory authorities)
    TOR_DIR_AUTHORITIES = [
        "128.31.0.34",  # moria1
        "86.59.21.38",  # tor26
        "194.109.206.212",  # dizum
        "76.73.17.194",  # dannenberg
        "171.25.193.9",  # maatuska
        "193.23.244.244",  # faravahar
        "199.58.81.95",  # gabelmoo
        "204.13.164.118",  # longclaw
    ]
    
    def __init__(self):
        self.capturing = False
        self.capture_thread: Optional[threading.Thread] = None
        self.packets: List[scapy.Packet] = []
        self.capture_start_time: Optional[float] = None
        self.output_path: Optional[str] = None
        self.packet_count = 0
        self.tor_packet_count = 0
        self.stop_event = threading.Event()
        self._capture_duration: Optional[float] = None  # Store duration for stop_filter
    
    def _is_tor_packet(self, packet: scapy.Packet) -> bool:
        """Check if packet is likely Tor traffic"""
        if IP not in packet:
            return False
        
        ip_layer = packet[IP]
        
        # Check TCP ports
        if TCP in packet:
            tcp = packet[TCP]
            if tcp.dport in self.TOR_PORTS or tcp.sport in self.TOR_PORTS:
                return True
            
            # Check for connections to Tor directory authorities
            if ip_layer.dst in self.TOR_DIR_AUTHORITIES or ip_layer.src in self.TOR_DIR_AUTHORITIES:
                return True
        
        # Check UDP ports (Tor directory protocol)
        if UDP in packet:
            udp = packet[UDP]
            if udp.dport in self.TOR_DIR_PORTS or udp.sport in self.TOR_DIR_PORTS:
                return True
        
        # Check for TLS handshake on port 443 (Tor uses TLS)
        if TCP in packet:
            tcp = packet[TCP]
            if tcp.dport == 443 or tcp.sport == 443:
                # Check if it's a TLS handshake
                if tcp.flags == 2:  # SYN flag (connection initiation)
                    return True
        
        return False
    
    def _packet_handler(self, packet: scapy.Packet):
        """Handle captured packet"""
        if self.stop_event.is_set():
            return  # Stop capturing
        
        self.packet_count += 1
        
        # Check if it's Tor traffic
        if self._is_tor_packet(packet):
            self.tor_packet_count += 1
            self.packets.append(packet)
            return
        
        # Also capture related traffic (same IP pairs)
        # This helps with side-channel analysis
        if IP in packet:
            ip_layer = packet[IP]
            # Capture packets from/to same IPs as Tor traffic
            if self.packets:
                # Check if this IP was seen in Tor packets
                for tor_pkt in self.packets[-100:]:  # Check last 100 Tor packets
                    if IP in tor_pkt:
                        tor_ip = tor_pkt[IP]
                        if (ip_layer.src == tor_ip.src or 
                            ip_layer.dst == tor_ip.dst or
                            ip_layer.src == tor_ip.dst or
                            ip_layer.dst == tor_ip.src):
                            self.packets.append(packet)
                            return
    
    def _capture_loop(self, interface: str, filter_str: Optional[str] = None):
        """Main capture loop"""
        try:
            # Build more comprehensive filter - capture ALL TCP/UDP traffic
            # We'll filter for Tor in Python to catch everything
            if not filter_str:
                # Capture all TCP/UDP traffic (we'll filter in Python for better detection)
                filter_str = "tcp or udp"
            
            # Verify interface exists
            available_interfaces = scapy.get_if_list()
            
            # Start capturing with callback
            packet_count_before = self.packet_count
            
            def packet_callback(pkt):
                try:
                    self._packet_handler(pkt)
                except Exception:
                    pass
            
            # Capture with timeout to periodically check stop_event
            # Scapy's stop_filter is checked after each packet, but we also want to respect duration
            start_time = time.time()
            def should_stop(pkt):
                # Check stop event first (fastest check)
                if self.stop_event.is_set():
                    return True
                # Check duration if set (check every packet)
                if self._capture_duration and self.capture_start_time:
                    elapsed = time.time() - self.capture_start_time
                    if elapsed >= self._capture_duration:
                        # Duration reached - stop immediately
                        self.stop_event.set()
                        return True
                return False
            
            scapy.sniff(
                iface=interface,
                filter=filter_str,
                prn=packet_callback,
                stop_filter=should_stop,
                store=False  # Don't store all packets in memory
            )
            
        except PermissionError:
            self.capturing = False
        except Exception:
            self.capturing = False
    
    def start_capture(
        self, 
        interface: Optional[str] = None,
        duration: int = 60,
        output_path: Optional[str] = None,
        filter_str: Optional[str] = None
    ) -> str:
        # FORCE 60 seconds - always use 60 seconds regardless of input
        duration = 60
        """
        Start capturing Tor traffic
        
        Args:
            interface: Network interface (None = auto-detect)
            duration: Capture duration in seconds
            output_path: Path to save PCAP file
            filter_str: Custom BPF filter
        
        Returns:
            Path to saved PCAP file
        """
        if self.capturing:
            raise RuntimeError("Capture already in progress")
        
        # Auto-detect interface if not provided
        if not interface:
            interfaces = scapy.get_if_list()
            # Prefer common interface names
            preferred = ['eth0', 'wlan0', 'enp0s3', 'ens33', 'eth1']
            for pref in preferred:
                if pref in interfaces:
                    interface = pref
                    break
            if not interface:
                interface = interfaces[0] if interfaces else None
            
            if not interface:
                raise RuntimeError("No network interface found")
        
        # Generate output path
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(
                settings.UPLOAD_DIR,
                f"live_capture_{timestamp}.pcap"
            )
        
        self.output_path = output_path
        self.capturing = True
        self.packets = []
        self.packet_count = 0
        self.tor_packet_count = 0
        self.capture_start_time = time.time()
        self._capture_duration = float(duration) if duration > 0 else None
        self.stop_event.clear()
        
        # Start capture thread
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, filter_str),
            daemon=True
        )
        self.capture_thread.start()
        
        # Give thread a moment to start
        time.sleep(0.5)
        
        # Check if thread is still alive (capture started successfully)
        if not self.capture_thread.is_alive() and self.capturing:
            self.capturing = False
        
        # Graceful stop at exact duration
        if duration > 0:
            def stop_after_duration():
                time.sleep(duration)
                if self.capturing:
                    self.stop_event.set()
                    time.sleep(0.5)
                    if self.capturing:
                        self.stop_capture()
            
            duration_thread = threading.Thread(target=stop_after_duration, daemon=False)
            duration_thread.start()
        
        return output_path
    
    def stop_capture(self) -> Optional[str]:
        """Stop capturing and save PCAP file"""
        if not self.capturing:
            return None
        
        self.stop_event.set()
        self.capturing = False
        
        # Wait for thread to finish (max 5 seconds)
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=5)
        
        # Save captured packets
        if self.packets and self.output_path:
            try:
                # Ensure directory exists
                output_dir = os.path.dirname(self.output_path)
                if output_dir and not os.path.exists(output_dir):
                    os.makedirs(output_dir, exist_ok=True)
                
                # Make path absolute if relative
                if not os.path.isabs(self.output_path):
                    self.output_path = os.path.abspath(self.output_path)
                
                scapy.wrpcap(self.output_path, self.packets)
                
                # Verify file was saved
                if os.path.exists(self.output_path):
                    return self.output_path
                else:
                    return None
            except Exception:
                return None
        
        return None
    
    def get_status(self) -> dict:
        """Get current capture status"""
        duration = 0
        if self.capture_start_time:
            duration = time.time() - self.capture_start_time
        
        return {
            "capturing": self.capturing,
            "duration": duration,
            "packet_count": self.packet_count,
            "tor_packet_count": self.tor_packet_count,
            "output_path": self.output_path
        }
    
    def get_available_interfaces(self) -> List[str]:
        """Get list of available network interfaces"""
        try:
            return scapy.get_if_list()
        except:
            return []


# Global capture instance
_live_capture: Optional[LiveTorCapture] = None


def get_live_capture() -> LiveTorCapture:
    """Get or create global live capture instance"""
    global _live_capture
    if _live_capture is None:
        _live_capture = LiveTorCapture()
    return _live_capture

