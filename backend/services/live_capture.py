import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from typing import Optional, Callable, List
import threading
import time
from datetime import datetime
from pathlib import Path
import os
import platform
import socket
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
        self.last_error: Optional[str] = None
        self._lock = threading.Lock() # Added for thread-safe access to shared state
        self._pcap_writer = None
    
    def _is_tor_packet(self, packet: scapy.Packet) -> bool:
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
        if self.stop_event.is_set():
            return  # Stop capturing
        
        self.packet_count += 1
        try:
            if self._pcap_writer:
                self._pcap_writer.write(packet)
        except Exception:
            pass
        
        # Check if it's Tor traffic
        if self._is_tor_packet(packet):
            self.tor_packet_count += 1
            self.packets.append(packet)
            return
        
        if IP in packet:
            ip_layer = packet[IP]
            if self.packets:
                for tor_pkt in self.packets[-100:]:  # Check last 100 Tor packets
                    if IP in tor_pkt:
                        tor_ip = tor_pkt[IP]
                        if (ip_layer.src == tor_ip.src or 
                            ip_layer.dst == tor_ip.dst or
                            ip_layer.src == tor_ip.dst or
                            ip_layer.dst == tor_ip.src):
                            self.packets.append(packet)
        return False
    
    def _normalize_interface(self, interface: str) -> str:
        try:
            if platform.system() == "Windows":
                try:
                    from scapy.arch.windows import get_windows_if_list
                    for info in get_windows_if_list():
                        guid = info.get("guid")
                        name = info.get("name")
                        friendly = info.get("friendly_name") or info.get("description")
                        if interface in (guid, name, friendly):
                            return name or interface
                except Exception:
                    pass
                if interface.startswith("{") and interface.endswith("}") and len(interface) == 38:
                    return "\\Device\\NPF_" + interface
        except Exception:
            pass
        return interface
    
    def _interface_exists(self, interface: str) -> bool:
        try:
            interfaces = set(scapy.get_if_list())
            if interface in interfaces:
                return True
            if platform.system() == "Windows":
                try:
                    from scapy.arch.windows import get_windows_if_list
                    for info in get_windows_if_list():
                        guid = info.get("guid")
                        name = info.get("name")
                        if interface in (name, guid, f"\\Device\\NPF_{guid}"):
                            return True
                except Exception:
                    pass
        except Exception:
            pass
        return False
    
    def _capture_loop(self, interface: str, filter_str: Optional[str] = None):
        try:
            if not filter_str:
                filter_str = "tcp or udp"
            
            try:
                if platform.system() == "Windows":
                    from scapy.config import conf
                    conf.use_pcap = True
            except Exception as e:
                with self._lock:
                    self.last_error = f"Windows pcap config error: {str(e)}"
            
            # Verify interface exists (Windows-aware)
            if not self._interface_exists(interface):
                with self._lock:
                    self.last_error = f"Invalid interface: {interface}"
                self.stop_event.set()
                with self._lock:
                    self.capturing = False
                return
            
            packet_count_before = self.packet_count
            
            def packet_callback(pkt):
                try:
                    self._packet_handler(pkt)
                except Exception as e:
                    with self._lock:
                        self.last_error = f"Packet handler error: {str(e)}"
            
            start_time = time.time()
            def should_stop(pkt):
                if self.stop_event.is_set():
                    return True
                if self._capture_duration and self.capture_start_time:
                    elapsed = time.time() - self.capture_start_time
                    if elapsed >= self._capture_duration:
                        self.stop_event.set()
                        return True
                return False
            
            print(f"DEBUG: Attempting to sniff on interface: {interface} with filter: {filter_str}")
            try:
                scapy.sniff(
                    iface=interface,
                    filter=filter_str,
                    prn=packet_callback,
                    stop_filter=should_stop,
                    store=False  # Don't store all packets in memory
                )
            except Exception as e:
                print(f"DEBUG: Sniff failed with filter '{filter_str}' on interface '{interface}': {str(e)}. Retrying without filter...")
                with self._lock:
                    self.last_error = f"Sniff failed with filter '{filter_str}': {str(e)}. Retrying without filter..."
                # Fallback to unfiltered capture
                scapy.sniff(
                    iface=interface,
                    prn=packet_callback,
                    stop_filter=should_stop,
                    store=False
                )
            
        except PermissionError as e:
            print(f"DEBUG: Permission denied: {str(e)}. Run as Administrator (Windows) or with sudo/CAP_NET_RAW (Linux)")
            with self._lock:
                self.last_error = f"Permission denied: {str(e)}. Run as Administrator (Windows) or with sudo/CAP_NET_RAW (Linux)"
                self.capturing = False
        except Exception as e:
            print(f"DEBUG: Capture loop error: {str(e)}")
            with self._lock:
                self.last_error = f"Capture loop error: {str(e)}"
                self.capturing = False
    
    def start_capture(
        self, 
        interface: Optional[str] = None,
        duration: int = 60,
        output_path: Optional[str] = None,
        filter_str: Optional[str] = None
    ) -> str:
        print(f"DEBUG: Starting capture with interface={interface}, duration={duration}, output_path={output_path}, filter_str={filter_str}")
        if self.capturing:
            raise RuntimeError("Capture already in progress")
        
        if not interface:
            interfaces_data = self.get_available_interfaces()
            interfaces = [iface["scapy_name"] for iface in interfaces_data]
            preferred = ['eth0', 'wlan0', 'enp0s3', 'ens33', 'eth1', 'Ethernet', 'Wi-Fi', 'Ethernet 2', 'WLAN', 'Local Area Connection']
            
            selected_interface = None
            for pref in preferred:
                for iface_data in interfaces_data:
                    if iface_data["friendly_name"] == pref or iface_data["scapy_name"] == pref:
                        selected_interface = iface_data["scapy_name"]
                        break
                if selected_interface:
                    break
            
            if not selected_interface and interfaces:
                selected_interface = interfaces[0]
            
            if not selected_interface:
                print("DEBUG: No network interface found")
                raise RuntimeError("No network interface found")
            interface = selected_interface
        
        interface = self._normalize_interface(interface)
        
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = os.path.join(
                settings.UPLOAD_DIR,
                f"live_capture_{timestamp}.pcap"
            )
        
        with self._lock:
            self.output_path = output_path
            self.capturing = True
            self.packets = []
            self.packet_count = 0
            self.tor_packet_count = 0
            self.capture_start_time = time.time()
            self._capture_duration = float(duration) if duration > 0 else None
            self.stop_event.clear()
            self.last_error = None
        
        try:
            output_dir = os.path.dirname(self.output_path)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir, exist_ok=True)
            if not os.path.isabs(self.output_path):
                self.output_path = os.path.abspath(self.output_path)
            from scapy.utils import PcapWriter
            self._pcap_writer = PcapWriter(self.output_path, append=False, sync=True)
        except Exception as e:
            with self._lock:
                self.last_error = f"PcapWriter init error: {str(e)}"
        
        print(f"DEBUG: Initializing capture thread for interface {interface}")
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, filter_str),
            daemon=True
        )
        self.capture_thread.start()
        
        time.sleep(0.5)
        
        if not self.capture_thread.is_alive() and self.capturing:
            print("DEBUG: Capture thread not alive after 0.5s, setting capturing to False")
            self.capturing = False
        
        if duration > 0:
            print(f"DEBUG: Starting duration thread for {duration} seconds")
            def stop_after_duration():
                time.sleep(duration)
                self.stop_event.set()
                self.stop_capture()
            
            duration_thread = threading.Thread(target=stop_after_duration, daemon=False)
            duration_thread.start()
        
        return output_path
    
    def stop_capture(self) -> Optional[str]:
        print("DEBUG: stop_capture called")
        self.stop_event.set()
        with self._lock:
            self.capturing = False
        
        if self.capture_thread and self.capture_thread.is_alive():
            print("DEBUG: Joining capture thread")
            self.capture_thread.join(timeout=5)
        
        try:
            if self._pcap_writer:
                try:
                    self._pcap_writer.close()
                except Exception:
                    pass
                self._pcap_writer = None
        except Exception:
            pass
        
        if self.output_path and os.path.exists(self.output_path):
            print(f"DEBUG: PCAP available at {self.output_path}")
            return self.output_path
        else:
            print("DEBUG: No output file found")
            return None
    
    def get_status(self) -> dict:
        duration = 0.0
        if self.capture_start_time:
            duration = float(time.time() - self.capture_start_time)
        
        status = {
            "capturing": self.capturing,
            "duration": duration,
            "packet_count": self.packet_count,
            "tor_packet_count": self.tor_packet_count,
            "output_path": self.output_path,
            "error": self.last_error
        }
        print(f"DEBUG: get_status called, returning: {status}")
        return status
    
    def get_available_interfaces(self) -> List[dict]:
        """Get list of available network interfaces with friendly names on Windows"""
        try:
            import platform
            if platform.system() == "Windows":
                try:
                    try:
                        from scapy.arch.windows import get_windows_if_list
                        import psutil
                        win_list = get_windows_if_list()
                        stats = psutil.net_if_stats()
                        addrs = psutil.net_if_addrs()
                        def _ipv4_for(name) -> Optional[str]:
                            try:
                                if name in addrs:
                                    for a in addrs[name]:
                                        if a.family == socket.AF_INET and a.address:
                                            return a.address
                            except Exception:
                                return None
                            return None
                        mac_map = {}
                        try:
                            for n, addr_list in addrs.items():
                                for a in addr_list:
                                    addr_str = getattr(a, "address", "") or ""
                                    if ":" in addr_str or "-" in addr_str:
                                        m = addr_str.lower().replace("-", ":")
                                        mac_map[n] = m
                                        break
                        except Exception:
                            pass
                        filtered = []
                        for info in win_list:
                            name = info.get("name") or info.get("guid")
                            friendly = info.get("friendly_name") or info.get("description")
                            win_mac = (info.get("mac") or "").lower().replace("-", ":")
                            if not friendly:
                                try:
                                    for n, m in mac_map.items():
                                        if win_mac and m == win_mac:
                                            friendly = n
                                            break
                                except Exception:
                                    pass
                            if not friendly:
                                friendly = name
                            # Exclude virtual/loopback adapters
                            text = (friendly or "") + " " + (name or "")
                            exclude_words = ["Loopback", "Npcap", "Virtual", "VMware", "Hyper-V", "Bluetooth", "Teredo"]
                            if any(w.lower() in text.lower() for w in exclude_words):
                                continue
                            # Require interface up and IPv4 address if available
                            is_up = True
                            if name in stats:
                                is_up = stats[name].isup
                            has_ipv4 = bool(_ipv4_for(friendly) or _ipv4_for(name))
                            if not is_up:
                                continue
                            # Build scapy_name preference
                            scapy_name = name
                            ip = _ipv4_for(friendly) or _ipv4_for(name)
                            display = f"{friendly} ({ip})" if ip else friendly
                            filtered.append({"friendly_name": display, "scapy_name": scapy_name})
                        if filtered:
                            return filtered
                    except Exception:
                        pass
                    import psutil
                    # Get Scapy's internal interface list (raw names)
                    scapy_interfaces = scapy.get_if_list()
                    # Get psutil's interface addresses for friendly names
                    psutil_if_addrs = psutil.net_if_addrs()
                    
                    interfaces_map = {}
                    for scapy_iface in scapy_interfaces:
                        # Try to find a friendly name for the scapy_iface
                        friendly_name = scapy_iface
                        for psutil_name, addrs in psutil_if_addrs.items():
                            # Heuristic: check if scapy_iface contains psutil_name or vice-versa
                            # This is a bit fragile, but often works for common cases
                            if psutil_name in scapy_iface or scapy_iface in psutil_name:
                                friendly_name = psutil_name
                                break
                        interfaces_map[friendly_name] = scapy_iface
                    
                    result_interfaces = []
                    for friendly, scapy_raw in interfaces_map.items():
                        # Try to get IP address for more context
                        ip_address = None
                        for psutil_name, addrs in psutil_if_addrs.items():
                            if psutil_name == friendly:
                                for snicaddr in addrs:
                                    if snicaddr.family == socket.AF_INET: # IPv4 address
                                        ip_address = snicaddr.address
                                        break
                                if ip_address:
                                    break
                        
                        display_name = friendly
                        if ip_address:
                            display_name = f"{friendly} ({ip_address})"
                        
                        # Filter out loopbacks and virtuals
                        exclude_words = ["Loopback", "Npcap", "Virtual", "VMware", "Hyper-V", "Bluetooth", "Teredo"]
                        text = display_name + " " + scapy_raw
                        if any(w.lower() in text.lower() for w in exclude_words):
                            continue
                        result_interfaces.append({"friendly_name": display_name, "scapy_name": scapy_raw})
                    
                    if result_interfaces:
                        return result_interfaces
                    else:
                        # Fallback if no mapping found
                        return [
                            {"friendly_name": iface, "scapy_name": iface} 
                            for iface in scapy.get_if_list()
                        ]
                except ImportError:
                    print("Warning: psutil not installed. Install it with 'pip install psutil' for better Windows interface names.")
                    return [
                        {"friendly_name": iface, "scapy_name": iface} 
                        for iface in scapy.get_if_list()
                    ]
                except Exception as e:
                    print(f"Warning: Error getting interfaces with psutil: {e}. Falling back to scapy.")
                    return [
                        {"friendly_name": iface, "scapy_name": iface} 
                        for iface in scapy.get_if_list()
                    ]
            else:
                # On Linux/Mac, use scapy directly and try to add IP if possible
                import socket
                all_interfaces = []
                for iface in scapy.get_if_list():
                    display_name = iface
                    try:
                        # Get IP address for the interface
                        ip_address = socket.gethostbyname(iface)
                        display_name = f"{iface} ({ip_address})"
                    except socket.gaierror:
                        # If no IP is found, just use the interface name
                        pass
                    except Exception as e:
                        print(f"Warning: Could not get IP for interface {iface}: {e}")
                    all_interfaces.append({"friendly_name": display_name, "scapy_name": iface})
                return all_interfaces
        except Exception as e:
            print(f"Error getting network interfaces: {e}")
            return []


# Global capture instance
_live_capture: Optional[LiveTorCapture] = None


def get_live_capture() -> LiveTorCapture:
    global _live_capture
    if _live_capture is None:
        _live_capture = LiveTorCapture()
    return _live_capture
