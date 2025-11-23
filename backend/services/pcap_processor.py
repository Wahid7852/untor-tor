"""
PCAP file processing and flow extraction
"""
import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from collections import defaultdict
from datetime import datetime
import hashlib
import ipaddress
import geoip2.database
import geoip2.errors
from typing import List, Dict, Optional, Tuple
import numpy as np
from dataclasses import dataclass


@dataclass
class PacketInfo:
    """Information extracted from a single packet"""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    size: int
    tcp_flags: Optional[int] = None
    tcp_timestamp: Optional[float] = None
    tcp_window: Optional[int] = None


@dataclass
class FlowFeatures:
    """Extracted features for a flow"""
    # 5-tuple
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    
    # Timing
    start_time: datetime
    end_time: datetime
    duration: float
    
    # Packet statistics
    packet_count: int
    byte_count: int
    
    # IAT (Inter-Arrival Time) features
    iat_mean: float
    iat_std: float
    iat_min: float
    iat_max: float
    
    # Burst features
    burst_count: int
    burst_duration: float
    
    # Throughput
    throughput_mean: float
    throughput_peak: float
    
    # TCP features
    tcp_timestamp_mean: Optional[float]
    tcp_timestamp_std: Optional[float]
    tcp_window_mean: Optional[float]
    
    # Entropy
    entropy_score: float
    
    # Metadata
    arp_mac: Optional[str]
    asn: Optional[int]
    as_name: Optional[str]


class PCAPProcessor:
    """Process PCAP files and extract flows with features"""
    
    def __init__(self, geoip_db_path: Optional[str] = None):
        self.geoip_reader = None
        if geoip_db_path:
            try:
                self.geoip_reader = geoip2.database.Reader(geoip_db_path)
            except:
                pass
    
    def extract_flows(self, pcap_path: str) -> List[FlowFeatures]:
        """Extract flows from PCAP file"""
        flows_dict = defaultdict(list)
        arp_table = {}
        
        packets = scapy.rdpcap(pcap_path)
        
        for packet in packets:
            if ARP in packet:
                arp = packet[ARP]
                if arp.op == 1:  # ARP request
                    arp_table[arp.psrc] = packet[Ether].src
                elif arp.op == 2:  # ARP reply
                    arp_table[arp.pdst] = packet[Ether].src
            
            if IP not in packet:
                continue
            
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = ip_layer.proto
            
            src_port = 0
            dst_port = 0
            
            if TCP in packet:
                tcp = packet[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                tcp_flags = tcp.flags
                tcp_timestamp = None
                tcp_window = tcp.window
                
                for opt in tcp.options:
                    if opt[0] == 'Timestamp':
                        tcp_timestamp = opt[1][0] if len(opt[1]) > 0 else None
                        break
                
                packet_info = PacketInfo(
                    timestamp=float(packet.time),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol="TCP",
                    size=len(packet),
                    tcp_flags=tcp_flags,
                    tcp_timestamp=tcp_timestamp,
                    tcp_window=tcp_window
                )
                
            elif UDP in packet:
                udp = packet[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                
                packet_info = PacketInfo(
                    timestamp=float(packet.time),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol="UDP",
                    size=len(packet)
                )
            else:
                continue
            
            flow_key = self._create_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
            flows_dict[flow_key].append(packet_info)
        
        flows = []
        for flow_key, packets in flows_dict.items():
            if len(packets) < 2:
                continue
            
            packets.sort(key=lambda p: p.timestamp)
            
            features = self._extract_features(packets, arp_table)
            if features:
                flows.append(features)
        
        return flows
    
    def _create_flow_key(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str) -> str:
        """Create bidirectional flow key"""
        if src_ip < dst_ip or (src_ip == dst_ip and src_port < dst_port):
            return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
    
    def _extract_features(self, packets: List[PacketInfo], arp_table: Dict[str, str]) -> Optional[FlowFeatures]:
        """Extract features from a flow's packets"""
        if len(packets) < 2:
            return None
        
        # Basic info
        first_packet = packets[0]
        last_packet = packets[-1]
        
        start_time = datetime.fromtimestamp(first_packet.timestamp)
        end_time = datetime.fromtimestamp(last_packet.timestamp)
        duration = last_packet.timestamp - first_packet.timestamp
        
        packet_count = len(packets)
        byte_count = sum(p.size for p in packets)
        
        timestamps = np.array([p.timestamp for p in packets])
        iats = np.diff(timestamps)
        
        iat_mean = float(np.mean(iats)) if len(iats) > 0 else 0.0
        iat_std = float(np.std(iats)) if len(iats) > 0 else 0.0
        iat_min = float(np.min(iats)) if len(iats) > 0 else 0.0
        iat_max = float(np.max(iats)) if len(iats) > 0 else 0.0
        
        burst_threshold = 0.01
        burst_count = 0
        burst_duration = 0.0
        in_burst = False
        burst_start = 0
        
        for i, iat in enumerate(iats):
            if iat < burst_threshold:
                if not in_burst:
                    in_burst = True
                    burst_start = timestamps[i]
                    burst_count += 1
            else:
                if in_burst:
                    in_burst = False
                    burst_duration += timestamps[i] - burst_start
        
        throughput_mean = byte_count / duration if duration > 0 else 0.0
        throughput_peak = max(p.size / (iats[i] if i < len(iats) and iats[i] > 0 else 0.001) 
                             for i, p in enumerate(packets[1:]))
        
        tcp_timestamps = [p.tcp_timestamp for p in packets if p.tcp_timestamp is not None]
        tcp_timestamp_mean = float(np.mean(tcp_timestamps)) if tcp_timestamps else None
        tcp_timestamp_std = float(np.std(tcp_timestamps)) if len(tcp_timestamps) > 1 else None
        
        tcp_windows = [p.tcp_window for p in packets if p.tcp_window is not None]
        tcp_window_mean = float(np.mean(tcp_windows)) if tcp_windows else None
        
        sizes = [p.size for p in packets]
        size_counts = {}
        for size in sizes:
            size_counts[size] = size_counts.get(size, 0) + 1
        
        entropy = 0.0
        total = len(sizes)
        if total > 0:
            for count in size_counts.values():
                p = count / total
                if p > 0:
                    entropy -= p * np.log2(p)
        
        max_entropy = np.log2(len(size_counts)) if len(size_counts) > 0 else 1.0
        entropy_score = entropy / max_entropy if max_entropy > 0 else 0.0
        
        arp_mac = arp_table.get(first_packet.src_ip) or arp_table.get(first_packet.dst_ip)
        
        asn = None
        as_name = None
        if self.geoip_reader:
            try:
                response = self.geoip_reader.asn(first_packet.dst_ip)
                asn = response.autonomous_system_number
                as_name = response.autonomous_system_organization
            except:
                pass
        
        return FlowFeatures(
            src_ip=first_packet.src_ip,
            dst_ip=first_packet.dst_ip,
            src_port=first_packet.src_port,
            dst_port=first_packet.dst_port,
            protocol=first_packet.protocol,
            start_time=start_time,
            end_time=end_time,
            duration=duration,
            packet_count=packet_count,
            byte_count=byte_count,
            iat_mean=iat_mean,
            iat_std=iat_std,
            iat_min=iat_min,
            iat_max=iat_max,
            burst_count=burst_count,
            burst_duration=burst_duration,
            throughput_mean=throughput_mean,
            throughput_peak=throughput_peak,
            tcp_timestamp_mean=tcp_timestamp_mean,
            tcp_timestamp_std=tcp_timestamp_std,
            tcp_window_mean=tcp_window_mean,
            entropy_score=entropy_score,
            arp_mac=arp_mac,
            asn=asn,
            as_name=as_name
        )

