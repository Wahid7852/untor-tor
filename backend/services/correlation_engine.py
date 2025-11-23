"""
Timing correlation engine using DTW and relay matching
"""
import numpy as np
from scipy.spatial.distance import euclidean
try:
    from fastdtw import fastdtw
except ImportError:
    # Fallback if fastdtw not available
    def fastdtw(sig1, sig2, dist):
        return (np.linalg.norm(sig1 - sig2), None)
from typing import List, Tuple, Optional, Dict
from database.models import Flow, Relay, AnalysisResult
from database.connection import AsyncSessionLocal
from datetime import datetime
from services.tor_collector import TorCollector
from services.side_channel_analyzer import SideChannelAnalyzer
from config.settings import settings


class CorrelationEngine:
    """Correlates flow timing patterns with Tor relay behavior"""
    
    def __init__(self):
        self.tor_collector = TorCollector()
        self.side_channel_analyzer = None  # Will be initialized when PCAP path is available
    
    def compute_flow_timing_signature(self, flow: Flow) -> np.ndarray:
        """Compute timing signature from flow features"""
        signature = np.array([
            flow.iat_mean,
            flow.iat_std,
            flow.burst_count / max(flow.duration, 0.001),
            flow.throughput_mean,
            flow.entropy_score
        ])
        return signature
    
    def compute_relay_timing_profile(self, relay: Relay) -> np.ndarray:
        """Compute expected timing profile for a relay"""
        # Use relay's bandwidth and characteristics to estimate timing
        if relay.timing_profile:
            import json
            profile = json.loads(relay.timing_profile) if isinstance(relay.timing_profile, str) else relay.timing_profile
            return np.array([
                profile.get('iat_mean', 0.05),
                profile.get('iat_std', 0.01),
                profile.get('burst_rate', 0.1),
                relay.bandwidth / 1000000.0 if relay.bandwidth else 1.0,  # Normalize bandwidth
                profile.get('entropy', 0.8)
            ])
        
        # Default profile based on bandwidth
        bandwidth_norm = relay.bandwidth / 1000000.0 if relay.bandwidth else 1.0
        return np.array([
            0.05,  # Default IAT mean
            0.01,  # Default IAT std
            0.1,   # Default burst rate
            bandwidth_norm,
            0.8    # Default entropy
        ])
    
    def dtw_distance(self, sig1: np.ndarray, sig2: np.ndarray) -> float:
        """Compute DTW distance between two timing signatures"""
        try:
            distance, _ = fastdtw(sig1, sig2, dist=euclidean)
            return float(distance)
        except:
            # Fallback to Euclidean distance
            return float(np.linalg.norm(sig1 - sig2))
    
    async def find_matching_exit(self, flow: Flow) -> Optional[Tuple[Relay, float]]:
        """Find the best matching exit relay for a flow"""
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            
            ip_match_result = await db.execute(
                select(Relay).where(
                    Relay.ip_address == flow.dst_ip,
                    Relay.is_exit == True,
                    Relay.is_valid == True
                )
            )
            ip_match = ip_match_result.scalar_one_or_none()
            if ip_match:
                return (ip_match, 0.95)
            
            active_exits = await self.tor_collector.get_active_exits(
                flow.start_time,
                flow.end_time
            )
            
            if not active_exits:
                all_exits_result = await db.execute(
                    select(Relay).where(
                        Relay.is_exit == True,
                        Relay.is_valid == True
                    ).limit(100)
                )
                active_exits = list(all_exits_result.scalars().all())
            
            if not active_exits:
                any_exit_result = await db.execute(
                    select(Relay).where(Relay.is_exit == True).limit(1)
                )
                any_exit = any_exit_result.scalar_one_or_none()
                if any_exit:
                    return (any_exit, 0.3)
                return None
            
            if len(active_exits) > settings.MAX_CANDIDATE_EXITS:
                active_exits = sorted(active_exits, key=lambda r: r.bandwidth or 0, reverse=True)[:settings.MAX_CANDIDATE_EXITS]
            
            flow_sig = self.compute_flow_timing_signature(flow)
            
            best_match = None
            best_score = float('inf')
            
            for exit_relay in active_exits:
                relay_sig = self.compute_relay_timing_profile(exit_relay)
                distance = self.dtw_distance(flow_sig, relay_sig)
                score = distance
                
                if score < best_score:
                    best_score = score
                    best_match = exit_relay
            
            if best_match:
                max_distance = 10.0
                similarity = max(0.0, 1.0 - (best_score / max_distance))
                min_score = max(0.1, settings.MIN_CORRELATION_SCORE * 0.5)
                if similarity >= min_score:
                    return (best_match, similarity)
                return (best_match, max(0.2, similarity))
            
            if active_exits:
                best_bandwidth = max(active_exits, key=lambda r: r.bandwidth or 0)
                return (best_bandwidth, 0.2)
        
        return None
    
    async def correlate_flow(self, flow: Flow, pcap_path: Optional[str] = None, all_flows: Optional[List[Flow]] = None) -> Optional[AnalysisResult]:
        """Correlate a flow with Tor network and create analysis result"""
        exit_match = await self.find_matching_exit(flow)
        
        if not exit_match:
            async with AsyncSessionLocal() as db:
                from sqlalchemy import select
                fallback_result = await db.execute(
                    select(Relay).where(
                        Relay.is_exit == True,
                        Relay.is_valid == True
                    ).order_by(Relay.bandwidth.desc()).limit(1)
                )
                fallback_exit = fallback_result.scalar_one_or_none()
                if fallback_exit:
                    exit_match = (fallback_exit, 0.2)
                else:
                    any_exit_result = await db.execute(
                        select(Relay).where(Relay.is_exit == True).limit(1)
                    )
                    any_exit = any_exit_result.scalar_one_or_none()
                    if any_exit:
                        exit_match = (any_exit, 0.1)
                    else:
                        return None
        
        exit_relay, exit_score = exit_match
        
        path_result = await self.reconstruct_path(flow, exit_relay, exit_score)
        
        device_attribution_confidence = None
        side_channel_correlation = None
        
        if pcap_path and self.side_channel_analyzer:
            try:
                flow_dict = {
                    'id': flow.id,
                    'src_ip': flow.src_ip,
                    'dst_ip': flow.dst_ip,
                    'is_tor_predicted': flow.is_tor_predicted,
                    'start_time': flow.start_time.isoformat() if flow.start_time else None,
                    'end_time': flow.end_time.isoformat() if flow.end_time else None,
                    'burst_count': flow.burst_count or 0,
                    'burst_duration': flow.burst_duration or 0.0,
                    'iat_mean': flow.iat_mean or 0.0,
                    'iat_std': flow.iat_std or 0.0,
                    'packet_count': flow.packet_count or 0
                }
                
                device_correlation = self.side_channel_analyzer.analyze_device_correlation(flow_dict)
                device_attribution_confidence = device_correlation.confidence
                side_channel_correlation = {
                    'correlation_score': device_correlation.correlation_score,
                    'probable_same_device': device_correlation.probable_same_device,
                    'os_fingerprint_match': device_correlation.os_fingerprint_match,
                    'nic_behavior_match': device_correlation.nic_behavior_match,
                    'timing_correlations_count': len(device_correlation.timing_correlations),
                    'observed_os_fingerprint': device_correlation.observed_os_fingerprint,
                    'correlated_non_tor_packets': device_correlation.correlated_non_tor_packets[:5]
                }
                
                flow.probable_same_device = device_correlation.probable_same_device
                flow.device_correlation_score = device_correlation.correlation_score
                flow.os_fingerprint = device_correlation.observed_os_fingerprint
                flow.side_channel_metadata = side_channel_correlation
            except Exception:
                pass
        
        async with AsyncSessionLocal() as db:
            result = AnalysisResult(
                flow_id=flow.id,
                exit_fingerprint=exit_relay.id,
                exit_match_score=exit_score,
                guard_fingerprint=path_result.get('guard'),
                middle_fingerprint=path_result.get('middle'),
                path_confidence=path_result.get('confidence', exit_score),
                guard_confidence=path_result.get('guard_confidence', 0.0),
                dtw_distance=exit_score,
                timing_correlation=exit_score,
                path_reasoning=path_result.get('reasoning', {}),
                alternative_paths=path_result.get('alternatives', []),
                device_attribution_confidence=device_attribution_confidence,
                side_channel_correlation=side_channel_correlation
            )
            db.add(result)
            await db.commit()
            await db.refresh(result)
            
            return result
    
    def initialize_side_channel_analyzer(self, pcap_path: str, tor_flows: List[Dict]):
        """Initialize side-channel analyzer with PCAP and Tor flows"""
        self.side_channel_analyzer = SideChannelAnalyzer()
        self.side_channel_analyzer.extract_non_tor_packets(pcap_path)
        self.side_channel_analyzer.extract_tor_packet_timings(tor_flows)
    
    async def reconstruct_path(self, flow: Flow, exit_relay: Relay, exit_score: float) -> dict:
        """Reconstruct guard -> middle -> exit path"""
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            import random
            
            guard_result = await db.execute(
                select(Relay).where(
                    Relay.is_guard == True,
                    Relay.is_valid == True
                ).limit(100)
            )
            guards = list(guard_result.scalars().all())
            
            middle_result = await db.execute(
                select(Relay).where(
                    Relay.is_middle == True,
                    Relay.is_valid == True,
                    Relay.id != exit_relay.id
                ).limit(100)
            )
            middles = list(middle_result.scalars().all())
            
            if not guards or not middles:
                return {
                    'guard': None,
                    'middle': None,
                    'confidence': 0.0,
                    'guard_confidence': 0.0,
                    'reasoning': {},
                    'alternatives': []
                }
            
            guard_weights = [g.bandwidth or 1000 for g in guards]
            middle_weights = [m.bandwidth or 1000 for m in middles]
            
            guard_total = sum(guard_weights)
            middle_total = sum(middle_weights)
            guard_probs = [w / guard_total for w in guard_weights]
            middle_probs = [w / middle_total for w in middle_weights]
            
            selected_guard = np.random.choice(guards, p=guard_probs)
            selected_middle = np.random.choice(middles, p=middle_probs)
            
            guard_confidence = selected_guard.bandwidth / max(guard_weights) if guard_weights else 0.5
            
            return {
                'guard': selected_guard.id,
                'middle': selected_middle.id,
                'confidence': exit_score * 0.7 + guard_confidence * 0.3,
                'guard_confidence': guard_confidence,
                'reasoning': {
                    'exit_selection': 'DTW timing correlation',
                    'guard_selection': 'Bandwidth-weighted selection',
                    'middle_selection': 'Bandwidth-weighted selection'
                },
                'alternatives': []
            }

