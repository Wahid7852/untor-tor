import numpy as np
try:
    from scipy.spatial.distance import euclidean
except Exception:

    def euclidean(a, b):
        return float(np.linalg.norm(a - b))
try:
    from fastdtw import fastdtw
except ImportError:

    def fastdtw(sig1, sig2, dist):
        return (np.linalg.norm(sig1 - sig2), None)
from typing import List, Tuple, Optional, Dict, Any
import json
from database.models import Flow, Relay, AnalysisResult
from database.connection import AsyncSessionLocal, get_redis
from sqlalchemy.ext.asyncio import AsyncSession
from services.tor_collector import TorCollector
from services.side_channel_analyzer import SideChannelAnalyzer
from services.guard_estimator import GuardEstimator
from config.settings import settings

def make_json_serializable(obj: Any) -> Any:
    if isinstance(obj, np.integer):
        return int(obj)
    elif isinstance(obj, np.floating):
        return float(obj)
    elif isinstance(obj, bool):
        return obj
    elif hasattr(np, 'bool_') and isinstance(obj, np.bool_):
        return bool(obj)
    elif hasattr(np, 'bool8') and isinstance(obj, np.bool8):
        return bool(obj)
    elif isinstance(obj, np.ndarray):
        return obj.tolist()
    elif isinstance(obj, dict):
        return {key: make_json_serializable(value) for key, value in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [make_json_serializable(item) for item in obj]
    elif isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    else:
        return str(obj)

class CorrelationEngine:

    def __init__(self):
        self.tor_collector = TorCollector()
        self.side_channel_analyzer = None
        self._sca_cache = {}

    def compute_flow_timing_signature(self, flow: Flow) -> np.ndarray:
        iat_mean = float(flow.iat_mean or 0.0)
        iat_std = float(flow.iat_std or 0.0)
        burst_count = float(flow.burst_count or 0.0)
        duration = float(flow.duration or 0.0)
        burst_rate = burst_count / (duration if duration > 0.001 else 0.001)
        throughput_mean = float(flow.throughput_mean or 0.0)
        entropy_score = float(flow.entropy_score or 0.0)
        signature = np.array([iat_mean, iat_std, burst_rate, throughput_mean, entropy_score], dtype=float)
        return signature

    def compute_relay_timing_profile(self, relay: Relay) -> np.ndarray:
        if relay.timing_profile:
            import json
            profile = json.loads(relay.timing_profile) if isinstance(relay.timing_profile, str) else relay.timing_profile
            return np.array([float(profile.get('iat_mean', 0.05)), float(profile.get('iat_std', 0.01)), float(profile.get('burst_rate', 0.1)), float(relay.bandwidth / 1000000.0) if relay.bandwidth else 1.0, float(profile.get('entropy', 0.8))], dtype=float)
        bandwidth_norm = float(relay.bandwidth / 1000000.0) if relay.bandwidth else 1.0
        return np.array([0.05, 0.01, 0.1, bandwidth_norm, 0.8], dtype=float)

    def dtw_distance(self, sig1: np.ndarray, sig2: np.ndarray) -> float:
        try:
            s1 = np.asarray(sig1, dtype=float)
            s2 = np.asarray(sig2, dtype=float)
            distance, _ = fastdtw(s1, s2, dist=euclidean)
            return float(distance)
        except:
            s1 = np.asarray(sig1, dtype=float)
            s2 = np.asarray(sig2, dtype=float)
            return float(np.linalg.norm(s1 - s2))

    async def _get_cached_all_exits(self, db: AsyncSession):
        redis = await get_redis()
        if redis:
            try:
                cached = await redis.get('tor:relays:all_exits_list')
                if cached:
                    import json
                    exit_ids = json.loads(cached)
                    from sqlalchemy import select
                    result = await db.execute(select(Relay).where(Relay.id.in_(exit_ids)).limit(100))
                    return list(result.scalars().all())
            except Exception:
                pass
        from sqlalchemy import select
        result = await db.execute(select(Relay).where(Relay.is_exit == True, Relay.is_valid == True).limit(100))
        exits = list(result.scalars().all())
        if redis and exits:
            try:
                exit_ids = [e.id for e in exits]
                await redis.setex('tor:relays:all_exits_list', 1800, json.dumps(exit_ids))
            except Exception:
                pass
        return exits

    async def find_matching_exit(self, flow: Flow, db: AsyncSession, fast_mode: bool=False) -> Optional[Tuple[Relay, float, float]]:
        from sqlalchemy import select
        ip_match_result = await db.execute(select(Relay).where(Relay.ip_address == flow.dst_ip, Relay.is_exit == True, Relay.is_valid == True))
        ip_match = ip_match_result.scalar_one_or_none()
        if ip_match:
            return (ip_match, 0.99, 0.0)
        active_exits = await self.tor_collector.get_active_exits(flow.start_time, flow.end_time)
        if not active_exits:
            active_exits = await self._get_cached_all_exits(db)
            if not active_exits:
                try:
                    await self.tor_collector.collect_all(force=True)
                except Exception:
                    pass
                active_exits = await self._get_cached_all_exits(db)
        if not active_exits:
            any_exit_result = await db.execute(select(Relay).where(Relay.is_exit == True).limit(1))
            any_exit = any_exit_result.scalar_one_or_none()
            if any_exit:
                return (any_exit, 0.3, 0.0)
            any_relay_result = await db.execute(select(Relay).limit(1))
            any_relay = any_relay_result.scalar_one_or_none()
            if any_relay:
                return (any_relay, 0.1, 0.0)
            return None
        if len(active_exits) > (settings.FAST_MAX_CANDIDATE_EXITS if fast_mode else settings.MAX_CANDIDATE_EXITS):
            active_exits = sorted(active_exits, key=lambda r: r.bandwidth or 0, reverse=True)[:settings.FAST_MAX_CANDIDATE_EXITS if fast_mode else settings.MAX_CANDIDATE_EXITS]
        flow_sig = self.compute_flow_timing_signature(flow)
        best_match = None
        best_score = float('inf')
        distances = []
        feature_weights = np.asarray([0.3, 0.2, 0.2, 0.2, 0.1], dtype=float)
        for exit_relay in active_exits:
            relay_sig = self.compute_relay_timing_profile(exit_relay)
            weighted_flow = np.asarray(flow_sig, dtype=float) * feature_weights
            weighted_relay = np.asarray(relay_sig, dtype=float) * feature_weights
            distance = self.dtw_distance(weighted_flow, weighted_relay)
            distances.append((exit_relay, float(distance)))
            score = distance
            if score < best_score:
                best_score = score
                best_match = exit_relay
        if best_match:
            if len(distances) < 2:
                return (best_match, 0.2, float(best_score))
            all_ds = np.asarray([d for _, d in distances], dtype=float)
            spread = float(np.std(all_ds))
            if not np.isfinite(spread) or spread < 1e-06:
                similarity = 0.2
            else:
                tau = max(spread * 2.0, float(np.median(all_ds)) * 0.05, 1e-03)
                deltas = (all_ds - float(best_score)) / tau
                weights = np.exp(-np.clip(deltas, 0.0, 50.0))
                denom = float(np.sum(weights)) if weights.size else 1.0
                similarity = float(weights.max() / denom) if denom > 0 else 0.2
            try:
                similarity = float(similarity) ** 0.7
            except Exception:
                similarity = float(similarity)
            min_score = max(0.1, settings.MIN_CORRELATION_SCORE * 0.5)
            similarity = float(min(0.99, max(0.0, similarity)))
            if similarity >= min_score:
                return (best_match, similarity, float(best_score))
            return (best_match, max(0.2, similarity), float(best_score))
        if active_exits:
            best_bandwidth = max(active_exits, key=lambda r: r.bandwidth or 0)
            return (best_bandwidth, 0.2, 0.0)
        return None

    async def correlate_flow(self, flow: Flow, pcap_path: Optional[str]=None, all_flows: Optional[List[Flow]]=None, db: Optional[AsyncSession]=None, fast_mode: bool=False) -> Optional[AnalysisResult]:
        use_provided_session = db is not None
        if use_provided_session:
            if db is None:
                return None
            return await self._correlate_flow_with_session(flow, pcap_path, db, commit=False, fast_mode=fast_mode)
        else:
            async with AsyncSessionLocal() as db:
                return await self._correlate_flow_with_session(flow, pcap_path, db, commit=True, fast_mode=fast_mode)

    async def _correlate_flow_with_session(self, flow: Flow, pcap_path: Optional[str], db: AsyncSession, commit: bool=True, fast_mode: bool=False) -> Optional[AnalysisResult]:
        if db is None:
            raise RuntimeError('Database session not provided')
        exit_match = await self.find_matching_exit(flow, db, fast_mode=fast_mode)
        if not exit_match:
            from sqlalchemy import select
            fallback_result = await db.execute(select(Relay).where(Relay.is_exit == True, Relay.is_valid == True).order_by(Relay.bandwidth.desc()).limit(1))
            fallback_exit = fallback_result.scalar_one_or_none()
            if fallback_exit:
                exit_match = (fallback_exit, 0.2, 0.0)
            else:
                any_exit_result = await db.execute(select(Relay).where(Relay.is_exit == True).limit(1))
                any_exit = any_exit_result.scalar_one_or_none()
                if any_exit:
                    exit_match = (any_exit, 0.1, 0.0)
                else:
                    any_relay_result = await db.execute(select(Relay).limit(1))
                    any_relay = any_relay_result.scalar_one_or_none()
                    if any_relay:
                        exit_match = (any_relay, 0.1, 0.0)
                    else:
                        return None
        exit_relay, exit_score, exit_distance = exit_match
        path_result = await self.reconstruct_path(flow, exit_relay, exit_score, db, fast_mode=fast_mode)
        device_attribution_confidence = None
        side_channel_correlation = None
        if pcap_path and self.side_channel_analyzer:
            try:
                flow_dict = {'id': flow.id, 'src_ip': flow.src_ip, 'dst_ip': flow.dst_ip, 'is_tor_predicted': flow.is_tor_predicted, 'start_time': flow.start_time.isoformat() if flow.start_time else None, 'end_time': flow.end_time.isoformat() if flow.end_time else None, 'burst_count': flow.burst_count or 0, 'burst_duration': flow.burst_duration or 0.0, 'iat_mean': flow.iat_mean or 0.0, 'iat_std': flow.iat_std or 0.0, 'packet_count': flow.packet_count or 0}
                device_correlation = self.side_channel_analyzer.analyze_device_correlation(flow_dict)
                device_attribution_confidence = device_correlation.confidence
                side_channel_correlation = {'correlation_score': device_correlation.correlation_score, 'probable_same_device': device_correlation.probable_same_device, 'os_fingerprint_match': device_correlation.os_fingerprint_match, 'nic_behavior_match': device_correlation.nic_behavior_match, 'timing_correlations_count': len(device_correlation.timing_correlations), 'observed_os_fingerprint': device_correlation.observed_os_fingerprint, 'correlated_non_tor_packets': device_correlation.correlated_non_tor_packets[:5]}
                side_channel_correlation = make_json_serializable(side_channel_correlation)
                flow.probable_same_device = bool(device_correlation.probable_same_device)
                flow.device_correlation_score = float(device_correlation.correlation_score)
                flow.os_fingerprint = make_json_serializable(device_correlation.observed_os_fingerprint)
                flow.side_channel_metadata = side_channel_correlation
            except Exception:
                pass
        base_confidence = float(path_result.get('confidence', exit_score))
        guard_conf = float(path_result.get('guard_confidence', 0.0))
        exit_similarity = float(exit_score)
        device_conf = float(device_attribution_confidence) if device_attribution_confidence is not None else None
        base_blend = 0.7 if device_conf is not None else 1.0
        device_blend = 0.3 if device_conf is not None else 0.0
        final_confidence = min(1.0, base_confidence * base_blend + (device_conf or 0.0) * device_blend)
        path_result['confidence'] = final_confidence
        exit_method = 'ip_match' if exit_similarity >= 0.9 else 'fallback' if exit_similarity <= 0.25 else 'dtw_match'
        low_reasons = []
        if exit_similarity < 0.4:
            low_reasons.append('weak exit timing similarity')
        if guard_conf < 0.5:
            low_reasons.append('low guard confidence')
        if device_conf is None:
            low_reasons.append('no side-channel evidence')
        elif device_conf < 0.5:
            low_reasons.append('weak side-channel corroboration')
        if (flow.packet_count or 0) < 100:
            low_reasons.append('limited packet count')
        if (flow.burst_count or 0) < 2:
            low_reasons.append('insufficient burst activity')
        reasoning = path_result.get('reasoning', {})
        reasoning.update({'exit_selection': 'IP address match' if exit_method == 'ip_match' else 'Fallback selection' if exit_method == 'fallback' else 'DTW timing correlation', 'confidence_breakdown': {'exit_similarity': exit_similarity, 'guard_confidence': guard_conf, 'device_attribution_confidence': device_conf if device_conf is not None else None, 'weights': {'exit': 0.85, 'guard': 0.15, 'base_blend': base_blend, 'device_blend': device_blend}, 'final_confidence': final_confidence}, 'low_confidence_reasons': low_reasons})
        path_result['reasoning'] = reasoning
        path_reasoning = make_json_serializable(path_result.get('reasoning', {}))
        alternative_paths = make_json_serializable(path_result.get('alternatives', []))
        side_channel_correlation_clean = make_json_serializable(side_channel_correlation) if side_channel_correlation else None
        result = AnalysisResult(flow_id=flow.id, exit_fingerprint=exit_relay.id, exit_match_score=float(exit_score), guard_fingerprint=path_result.get('guard'), middle_fingerprint=path_result.get('middle'), path_confidence=float(path_result.get('confidence', exit_score)), guard_confidence=float(path_result.get('guard_confidence', 0.0)), dtw_distance=float(exit_distance), timing_correlation=float(exit_score), path_reasoning=path_reasoning, alternative_paths=alternative_paths, device_attribution_confidence=float(device_attribution_confidence) if device_attribution_confidence is not None else None, side_channel_correlation=side_channel_correlation_clean)
        db.add(result)
        if commit:
            await db.commit()
            await db.refresh(result)
        else:
            await db.flush()
            await db.refresh(result)
        return result

    def initialize_side_channel_analyzer(self, pcap_path: str, tor_flows: List[Dict]):
        analyzer = self._sca_cache.get(pcap_path)
        if not analyzer:
            analyzer = SideChannelAnalyzer()
            analyzer.extract_non_tor_packets(pcap_path)
            analyzer.extract_tor_packet_timings(tor_flows)
            self._sca_cache[pcap_path] = analyzer
        self.side_channel_analyzer = analyzer

    async def _get_cached_relays(self, cache_key: str, query_func, db: AsyncSession):
        redis = await get_redis()
        if redis:
            try:
                cached = await redis.get(cache_key)
                if cached:
                    import json
                    relay_ids = json.loads(cached)
                    if relay_ids:
                        from sqlalchemy import select
                        result = await db.execute(select(Relay).where(Relay.id.in_(relay_ids)).limit(100))
                        cached_relays = list(result.scalars().all())
                        if cached_relays:
                            return cached_relays
            except Exception:
                pass
        relays = await query_func(db)
        if redis and relays:
            try:
                import json
                relay_ids = [r.id for r in relays]
                await redis.setex(cache_key, 1800, json.dumps(relay_ids))
            except Exception:
                pass
        return relays

    async def reconstruct_path(self, flow: Flow, exit_relay: Relay, exit_score: float, db: AsyncSession, fast_mode: bool=False) -> dict:
        from sqlalchemy import select
        import random
        ge = GuardEstimator()

        def parse_family(relay: Relay) -> set:
            try:
                fam = relay.family
                if not fam:
                    return set()
                if isinstance(fam, str):
                    fam = json.loads(fam)
                if isinstance(fam, list):
                    return {str(x) for x in fam if x}
            except Exception:
                return set()
            return set()

        async def get_guards(db):
            result = await db.execute(select(Relay).where(Relay.is_guard == True, Relay.is_valid == True).limit(100))
            return list(result.scalars().all())
        guards = await self._get_cached_relays('tor:relays:guards', get_guards, db)

        async def get_middles(db):
            result = await db.execute(select(Relay).where(Relay.is_middle == True, Relay.is_valid == True, Relay.id != exit_relay.id).limit(100))
            return list(result.scalars().all())
        middles = await self._get_cached_relays('tor:relays:middles', get_middles, db)
        if not guards or not middles:
            return {'guard': None, 'middle': None, 'confidence': 0.0, 'guard_confidence': 0.0, 'reasoning': {}, 'alternatives': []}
        guard_prob_map = None if fast_mode else await ge.monte_carlo_sample(db, exit_relay)
        if guard_prob_map:
            sorted_guards = sorted(guards, key=lambda g: guard_prob_map.get(g.id, 0.0), reverse=True)
            selected_guard = sorted_guards[0]
            guard_confidence = float(guard_prob_map.get(selected_guard.id, 0.0))
        else:
            guard_weights = [g.bandwidth or 1000 for g in guards]
            guard_total = sum(guard_weights)
            guard_probs = [w / guard_total for w in guard_weights] if guard_total > 0 else [1.0 / len(guards)] * len(guards)
            selected_guard = np.random.choice(guards, p=guard_probs)
            guard_confidence = selected_guard.bandwidth / max(guard_weights) if guard_weights else 0.5
        guard_family = parse_family(selected_guard)
        exit_family = parse_family(exit_relay)
        usable_middles = []
        for m in middles:
            if (m.id == selected_guard.id) or (m.id == exit_relay.id):
                continue
            if m.id in guard_family or m.id in exit_family:
                continue
            m_family = parse_family(m)
            if selected_guard.id in m_family or exit_relay.id in m_family:
                continue
            usable_middles.append(m)
        if not usable_middles:
            usable_middles = [m for m in middles if m.id != selected_guard.id and m.id != exit_relay.id]

        middle_bandwidths = [float(m.bandwidth or 0) for m in usable_middles]
        max_bw = max(middle_bandwidths) if middle_bandwidths else 1.0
        alternatives = []
        max_depth = int(getattr(settings, 'MAX_MIDDLE_HOPS', 3) or 3)
        max_depth = max(1, min(4, max_depth))
        top_k = int(getattr(settings, 'MAX_MIDDLE_POOL', 30) or 30)
        top_k = max(10, min(100, top_k))
        pool = sorted(usable_middles, key=lambda m: (m.bandwidth or 0), reverse=True)[: min(top_k, len(usable_middles))]

        strength_map = {}
        for m in pool:
            strength_map[m.id] = float(m.bandwidth or 0) / max_bw if max_bw > 0 else 0.0

        def add_chain(chain_ids: List[str]):
            if not chain_ids:
                return
            chain_strengths = [strength_map.get(mid, 0.0) for mid in chain_ids]
            chain_strength = float(np.mean(chain_strengths)) if chain_strengths else 0.0
            chain_strength *= float(0.92 ** (len(chain_ids) - 1))
            conf = float(exit_score) * 0.6 + float(guard_confidence) * 0.25 + chain_strength * 0.15
            alternatives.append({
                'guard': selected_guard.id,
                'exit': exit_relay.id,
                'middle': chain_ids[0],
                'middles': chain_ids,
                'confidence': conf,
                'middle_confidence': chain_strength
            })

        for m in pool:
            add_chain([m.id])

        if max_depth >= 2 and len(pool) >= 2:
            for i in range(min(len(pool), 25)):
                for j in range(i + 1, min(len(pool), 25)):
                    add_chain([pool[i].id, pool[j].id])
                    if len(alternatives) >= max(150, int(getattr(settings, 'MAX_MIDDLE_CANDIDATES', 50)) * 3):
                        break
                if len(alternatives) >= max(150, int(getattr(settings, 'MAX_MIDDLE_CANDIDATES', 50)) * 3):
                    break

        if max_depth >= 3 and len(pool) >= 3:
            ids = [m.id for m in pool[:25]]
            for _ in range(200):
                chain = random.sample(ids, k=3)
                add_chain(chain)
                if len(alternatives) >= max(200, int(getattr(settings, 'MAX_MIDDLE_CANDIDATES', 50)) * 4):
                    break

        alternatives.sort(key=lambda a: a.get('confidence', 0.0), reverse=True)
        alternatives = alternatives[:max(1, int(getattr(settings, 'MAX_MIDDLE_CANDIDATES', 50)))]
        selected_middle = None
        selected_middle_strength = 0.0
        if alternatives:
            selected_middle_id = alternatives[0].get('middle')
            selected_middle_strength = float(alternatives[0].get('middle_confidence') or 0.0)
            if selected_middle_id:
                selected_middle = next((m for m in usable_middles if m.id == selected_middle_id), None)
        if selected_middle is None:
            selected_middle = random.choice(usable_middles)
            try:
                selected_middle_strength = float(selected_middle.bandwidth or 0.0) / max_bw if max_bw > 0 else 0.0
            except Exception:
                selected_middle_strength = 0.0

        overall_confidence = float(exit_score) * 0.7 + float(guard_confidence) * 0.2 + float(selected_middle_strength) * 0.1
        if (flow.packet_count or 0) < 100:
            overall_confidence *= 0.9
        return {'guard': selected_guard.id, 'middle': selected_middle.id, 'confidence': float(min(1.0, max(0.0, overall_confidence))), 'guard_confidence': guard_confidence, 'reasoning': {'exit_selection': 'DTW timing correlation', 'guard_selection': 'Monte Carlo routing probability' if guard_prob_map else 'Bandwidth-weighted selection', 'middle_selection': 'Family-aware, bandwidth-ranked candidates'}, 'alternatives': alternatives}
