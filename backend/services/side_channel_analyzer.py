import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS
from scapy.layers.dhcp import DHCP
from typing import List, Dict, Optional, Tuple, Set
from dataclasses import dataclass, field
import numpy as np
from datetime import datetime
import hashlib

@dataclass
class NonTorPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    packet_type: str
    size: int
    ttl: Optional[int] = None
    tcp_window: Optional[int] = None
    tcp_options: Optional[List] = None
    dscp: Optional[int] = None
    ecn: Optional[int] = None
    dhcp_options: Optional[Dict] = None
    arp_op: Optional[int] = None

@dataclass
class OSFingerprint:
    ttl_values: Set[int] = field(default_factory=set)
    tcp_initial_window: Optional[int] = None
    tcp_options_order: Optional[str] = None
    ecn_support: bool = False
    dscp_values: Set[int] = field(default_factory=set)
    dhcp_fingerprint: Optional[str] = None
    arp_retry_interval: Optional[float] = None
    arp_frequency: Optional[float] = None
    mac_address: Optional[str] = None

    def to_dict(self) -> Dict:
        return {'ttl_values': sorted(list(self.ttl_values)), 'tcp_initial_window': self.tcp_initial_window, 'tcp_options_order': self.tcp_options_order, 'ecn_support': self.ecn_support, 'dscp_values': sorted(list(self.dscp_values)), 'dhcp_fingerprint': self.dhcp_fingerprint, 'arp_retry_interval': self.arp_retry_interval, 'arp_frequency': self.arp_frequency, 'mac_address': self.mac_address}

    def similarity_score(self, other: 'OSFingerprint') -> float:
        if not other:
            return 0.0
        score = 0.0
        weight_total = 0.0
        if self.ttl_values and other.ttl_values:
            ttl_overlap = len(self.ttl_values & other.ttl_values)
            ttl_union = len(self.ttl_values | other.ttl_values)
            if ttl_union > 0:
                score += 0.15 * (ttl_overlap / ttl_union)
                weight_total += 0.15
        if self.tcp_initial_window and other.tcp_initial_window:
            if self.tcp_initial_window == other.tcp_initial_window:
                score += 0.2
            weight_total += 0.2
        if self.tcp_options_order and other.tcp_options_order:
            if self.tcp_options_order == other.tcp_options_order:
                score += 0.25
            weight_total += 0.25
        if self.ecn_support == other.ecn_support:
            score += 0.1
        weight_total += 0.1
        if self.dscp_values and other.dscp_values:
            dscp_overlap = len(self.dscp_values & other.dscp_values)
            dscp_union = len(self.dscp_values | other.dscp_values)
            if dscp_union > 0:
                score += 0.1 * (dscp_overlap / dscp_union)
            weight_total += 0.1
        if self.dhcp_fingerprint and other.dhcp_fingerprint:
            if self.dhcp_fingerprint == other.dhcp_fingerprint:
                score += 0.15
            weight_total += 0.15
        if self.arp_retry_interval and other.arp_retry_interval:
            arp_diff = abs(self.arp_retry_interval - other.arp_retry_interval)
            if arp_diff < 0.1:
                score += 0.05 * (1.0 - min(arp_diff / 0.1, 1.0))
            weight_total += 0.05
        if weight_total > 0:
            return score / weight_total
        return 0.0

@dataclass
class TimingCorrelation:
    tor_packet_time: float
    non_tor_packet_time: float
    time_delta: float
    correlation_type: str

@dataclass
class DeviceCorrelation:
    tor_flow_id: str
    correlation_score: float
    timing_correlations: List[TimingCorrelation]
    os_fingerprint_match: float
    nic_behavior_match: float
    probable_same_device: bool
    observed_os_fingerprint: Dict
    correlated_non_tor_packets: List[Dict]
    confidence: float

class SideChannelAnalyzer:

    def __init__(self, timing_window_ms: Tuple[float, float]=(1.0, 30.0)):
        self.timing_window_min = timing_window_ms[0] / 1000.0
        self.timing_window_max = timing_window_ms[1] / 1000.0
        self.non_tor_packets: List[NonTorPacket] = []
        self.tor_packets: List[Tuple[float, str]] = []
        self.os_fingerprints: Dict[str, OSFingerprint] = {}

    def extract_non_tor_packets(self, pcap_path: str) -> List[NonTorPacket]:
        packets = []
        print(f'Extracting non-Tor packets from {pcap_path}')
        pcap_packets = scapy.rdpcap(pcap_path)
        for packet in pcap_packets:
            if IP not in packet:
                continue
            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = ip_layer.proto
            ttl = ip_layer.ttl
            tos = ip_layer.tos
            dscp = tos >> 2 & 63
            ecn = tos & 3
            packet_type = None
            tcp_window = None
            tcp_options = None
            dhcp_options = None
            arp_op = None
            if ARP in packet:
                packet_type = 'ARP'
                arp = packet[ARP]
                arp_op = arp.op
            elif ICMP in packet:
                packet_type = 'ICMP'
            elif UDP in packet:
                udp = packet[UDP]
                dst_port = udp.dport
                src_port = udp.sport
                if dst_port == 53 or src_port == 53:
                    if DNS in packet:
                        dns = packet[DNS]
                        if dst_port == 5353 or src_port == 5353:
                            packet_type = 'mDNS'
                        elif dst_port == 5355 or src_port == 5355:
                            packet_type = 'LLMNR'
                        else:
                            packet_type = 'DNS'
                elif dst_port == 123 or src_port == 123:
                    packet_type = 'NTP'
                elif dst_port == 67 or dst_port == 68 or src_port == 67 or (src_port == 68):
                    packet_type = 'DHCP'
                    if DHCP in packet:
                        dhcp = packet[DHCP]
                        dhcp_options = {}
                        for opt in dhcp.options:
                            if isinstance(opt, tuple):
                                dhcp_options[opt[0]] = opt[1] if len(opt) > 1 else None
            elif TCP in packet:
                tcp = packet[TCP]
                tcp_window = tcp.window
                dst_port = tcp.dport
                src_port = tcp.sport
                if tcp.options:
                    options_list = []
                    for opt in tcp.options:
                        if isinstance(opt, tuple):
                            opt_name = opt[0]
                            options_list.append(opt_name)
                    tcp_options = options_list
                if dst_port == 80 or src_port == 80:
                    packet_type = 'HTTP'
                elif dst_port == 443 or src_port == 443:
                    packet_type = 'HTTPS'
                elif dst_port == 8080 or src_port == 8080:
                    packet_type = 'HTTP_ALT'
            if packet_type:
                non_tor = NonTorPacket(timestamp=float(packet.time), src_ip=src_ip, dst_ip=dst_ip, protocol=packet_type, packet_type=packet_type, size=len(packet), ttl=ttl, tcp_window=tcp_window, tcp_options=tcp_options, dscp=dscp, ecn=ecn, dhcp_options=dhcp_options, arp_op=arp_op)
                packets.append(non_tor)
        print(f'Extracted {len(packets)} non-Tor packets')
        self.non_tor_packets = packets
        return packets

    def extract_tor_packet_timings(self, tor_flows: List[Dict]) -> List[Tuple[float, str]]:
        tor_timings = []
        for flow in tor_flows:
            if not flow.get('is_tor_predicted', False):
                continue
            start_time = flow.get('start_time')
            end_time = flow.get('end_time')
            src_ip = flow.get('src_ip')
            if start_time and src_ip:
                if isinstance(start_time, str):
                    start_time = datetime.fromisoformat(start_time.replace('Z', '+00:00'))
                if isinstance(end_time, str):
                    end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
                if isinstance(start_time, datetime):
                    start_ts = start_time.timestamp()
                else:
                    start_ts = float(start_time)
                if isinstance(end_time, datetime):
                    end_ts = end_time.timestamp()
                else:
                    end_ts = float(end_time) if end_time is not None else start_ts
                packet_count = flow.get('packet_count', 1)
                duration = end_ts - start_ts
                if duration > 0 and packet_count > 1:
                    for i in range(min(packet_count, 10)):
                        burst_time = start_ts + i * duration / packet_count
                        tor_timings.append((burst_time, src_ip))
                else:
                    tor_timings.append((start_ts, src_ip))
        self.tor_packets = tor_timings
        return tor_timings

    def build_os_fingerprint(self, ip_address: str) -> OSFingerprint:
        fingerprint = OSFingerprint()
        ip_packets = [p for p in self.non_tor_packets if p.src_ip == ip_address]
        if not ip_packets:
            return fingerprint
        ttl_values = set()
        tcp_windows = []
        tcp_options_orders = []
        dscp_values = set()
        ecn_support = False
        dhcp_fps = []
        arp_times = []
        mac_address = None
        for packet in ip_packets:
            if packet.ttl:
                ttl_values.add(packet.ttl)
            if packet.tcp_window:
                tcp_windows.append(packet.tcp_window)
            if packet.tcp_options:
                opts_str = ','.join((str(opt) for opt in packet.tcp_options))
                tcp_options_orders.append(opts_str)
            if packet.dscp is not None:
                dscp_values.add(packet.dscp)
            if packet.ecn and packet.ecn > 0:
                ecn_support = True
            if packet.packet_type == 'DHCP' and packet.dhcp_options:
                dhcp_fp_parts = []
                for key in sorted(packet.dhcp_options.keys()):
                    dhcp_fp_parts.append(f'{key}:{packet.dhcp_options[key]}')
                dhcp_fps.append('|'.join(dhcp_fp_parts))
            if packet.packet_type == 'ARP':
                arp_times.append(packet.timestamp)
        fingerprint.ttl_values = ttl_values
        if tcp_windows:
            fingerprint.tcp_initial_window = tcp_windows[0]
        if tcp_options_orders:
            from collections import Counter
            most_common = Counter(tcp_options_orders).most_common(1)
            if most_common:
                fingerprint.tcp_options_order = hashlib.md5(most_common[0][0].encode()).hexdigest()
        fingerprint.dscp_values = dscp_values
        fingerprint.ecn_support = ecn_support
        if dhcp_fps:
            fingerprint.dhcp_fingerprint = hashlib.md5('|'.join(dhcp_fps).encode()).hexdigest()
        if len(arp_times) > 1:
            arp_intervals = [arp_times[i + 1] - arp_times[i] for i in range(len(arp_times) - 1)]
            if arp_intervals:
                fingerprint.arp_retry_interval = float(np.mean(arp_intervals))
                interval = fingerprint.arp_retry_interval
                fingerprint.arp_frequency = 1.0 / interval if interval is not None and interval > 0 else None
        self.os_fingerprints[ip_address] = fingerprint
        return fingerprint

    def find_timing_correlations(self, tor_flow: Dict) -> List[TimingCorrelation]:
        correlations: List[TimingCorrelation] = []
        if not tor_flow.get('is_tor_predicted', False):
            return correlations
        src_ip = tor_flow.get('src_ip')
        start_time = tor_flow.get('start_time')
        end_time = tor_flow.get('end_time')
        if not src_ip or not start_time:
            return correlations
        if isinstance(start_time, str):
            start_time = datetime.fromisoformat(start_time.replace('Z', '+00:00'))
        if isinstance(end_time, str):
            end_time = datetime.fromisoformat(end_time.replace('Z', '+00:00'))
        if isinstance(start_time, datetime):
            start_ts = start_time.timestamp()
        else:
            start_ts = float(start_time)
        if isinstance(end_time, datetime):
            end_ts = end_time.timestamp()
        else:
            end_ts = float(end_time) if end_time is not None else start_ts
        for non_tor in self.non_tor_packets:
            if non_tor.src_ip != src_ip:
                continue
            time_delta = abs(non_tor.timestamp - start_ts)
            if self.timing_window_min <= time_delta <= self.timing_window_max:
                correlation = TimingCorrelation(tor_packet_time=start_ts, non_tor_packet_time=non_tor.timestamp, time_delta=time_delta, correlation_type='burst_proximity')
                correlations.append(correlation)
        return correlations

    def compute_nic_behavior_match(self, tor_flow: Dict, non_tor_packets: List[NonTorPacket]) -> float:
        if not non_tor_packets:
            return 0.0
        src_ip = tor_flow.get('src_ip')
        if not src_ip:
            return 0.0
        same_ip_packets = [p for p in non_tor_packets if p.src_ip == src_ip]
        if len(same_ip_packets) < 2:
            return 0.0
        tor_burst_count = tor_flow.get('burst_count', 0)
        tor_burst_duration = tor_flow.get('burst_duration', 0.0)
        non_tor_times = sorted([p.timestamp for p in same_ip_packets])
        non_tor_intervals = [non_tor_times[i + 1] - non_tor_times[i] for i in range(len(non_tor_times) - 1)]
        if not non_tor_intervals:
            return 0.0
        non_tor_iat_mean = np.mean(non_tor_intervals)
        non_tor_iat_std = np.std(non_tor_intervals)
        non_tor_jitter = non_tor_iat_std / non_tor_iat_mean if non_tor_iat_mean > 0 else 1.0
        tor_iat_mean = tor_flow.get('iat_mean', 0.0)
        tor_iat_std = tor_flow.get('iat_std', 0.0)
        tor_jitter = tor_iat_std / tor_iat_mean if tor_iat_mean > 0 else 1.0
        jitter_similarity = 1.0 - min(abs(tor_jitter - non_tor_jitter) / max(tor_jitter, non_tor_jitter, 0.1), 1.0)
        burst_similarity = 0.0
        if tor_burst_count > 0 and len(non_tor_intervals) > 0:
            non_tor_bursts = sum((1 for interval in non_tor_intervals if interval < 0.01))
            burst_ratio = min(non_tor_bursts / max(tor_burst_count, 1), 1.0)
            burst_similarity = 1.0 - abs(1.0 - burst_ratio)
        return jitter_similarity * 0.6 + burst_similarity * 0.4

    def analyze_device_correlation(self, tor_flow: Dict, threshold: float=0.6) -> DeviceCorrelation:
        src_ip = tor_flow.get('src_ip')
        if not src_ip:
            return DeviceCorrelation(tor_flow_id=tor_flow.get('id', ''), correlation_score=0.0, timing_correlations=[], os_fingerprint_match=0.0, nic_behavior_match=0.0, probable_same_device=False, observed_os_fingerprint={}, correlated_non_tor_packets=[], confidence=0.0)
        timing_correlations = self.find_timing_correlations(tor_flow)
        os_fingerprint = self.build_os_fingerprint(src_ip)
        same_ip_packets = [p for p in self.non_tor_packets if p.src_ip == src_ip]
        timing_score = 0.0
        if timing_correlations:
            for corr in timing_correlations:
                proximity_score = 1.0 - corr.time_delta / self.timing_window_max
                timing_score += proximity_score
            timing_score = min(timing_score / len(timing_correlations), 1.0) if timing_correlations else 0.0
        os_match_score = 0.0
        if os_fingerprint.ttl_values or os_fingerprint.tcp_initial_window:
            os_match_score = 0.5
        nic_match = self.compute_nic_behavior_match(tor_flow, same_ip_packets)
        correlation_score = timing_score * 0.4 + os_match_score * 0.3 + nic_match * 0.3
        probable_same_device = correlation_score >= threshold
        correlated_packets = []
        for corr in timing_correlations[:10]:
            for pkt in same_ip_packets:
                if abs(pkt.timestamp - corr.non_tor_packet_time) < 0.001:
                    correlated_packets.append({'timestamp': pkt.timestamp, 'packet_type': pkt.packet_type, 'size': pkt.size, 'time_delta_ms': corr.time_delta * 1000})
                    break
        confidence = min(correlation_score * (1.0 + len(timing_correlations) * 0.1), 1.0)
        return DeviceCorrelation(tor_flow_id=tor_flow.get('id', ''), correlation_score=correlation_score, timing_correlations=timing_correlations, os_fingerprint_match=os_match_score, nic_behavior_match=nic_match, probable_same_device=probable_same_device, observed_os_fingerprint=os_fingerprint.to_dict(), correlated_non_tor_packets=correlated_packets, confidence=confidence)
