from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, delete
from typing import List, Optional
import os
import uuid
from datetime import datetime

from database.connection import get_db, AsyncSessionLocal
from database.models import Flow, Relay, AnalysisResult, GuardEstimate
from services.flow_processor import FlowProcessor
from services.ml_classifier import TorFlowClassifier
from services.correlation_engine import CorrelationEngine
from services.guard_estimator import GuardEstimator
from services.report_generator import ReportGenerator
from services.tor_collector import TorCollector
from database.pcap_storage import store_pcap_path, get_pcap_path_by_flow_id
from services.live_capture import get_live_capture
from utils.tor_detector import check_tor_running, get_tor_socks_port, check_tor_browser_running, generate_test_tor_traffic
from config.settings import settings

router = APIRouter()

flow_processor = FlowProcessor()
ml_classifier = TorFlowClassifier()
correlation_engine = CorrelationEngine()
guard_estimator = GuardEstimator()
report_generator = ReportGenerator()
tor_collector = TorCollector()


@router.post("/upload-pcap")
async def upload_pcap(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db)
):
    """Upload and process PCAP file"""
    if not file.filename or not file.filename.endswith(('.pcap', '.pcapng')):
        raise HTTPException(status_code=400, detail="File must be a PCAP file")
    
    if hasattr(file, 'size') and file.size:
        if file.size > settings.MAX_UPLOAD_SIZE:
            max_size_mb = settings.MAX_UPLOAD_SIZE / (1024 * 1024)
            file_size_mb = file.size / (1024 * 1024)
            raise HTTPException(
                status_code=400, 
                detail=f"File too large: {file_size_mb:.2f}MB exceeds maximum of {max_size_mb:.2f}MB"
            )
    
    file_id = str(uuid.uuid4())
    file_path = os.path.join(settings.UPLOAD_DIR, f"{file_id}.pcap")
    
    total_size = 0
    with open(file_path, "wb") as f:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > settings.MAX_UPLOAD_SIZE:
                os.remove(file_path)
                max_size_mb = settings.MAX_UPLOAD_SIZE / (1024 * 1024)
                file_size_mb = total_size / (1024 * 1024)
                raise HTTPException(
                    status_code=400,
                    detail=f"File too large: {file_size_mb:.2f}MB exceeds maximum of {max_size_mb:.2f}MB"
                )
            f.write(chunk)
    
    try:
        flow_ids = await flow_processor.process_pcap(file_path, db_session=db)
        
        flows = []
        if flow_ids:
            result = await db.execute(select(Flow).where(Flow.id.in_(flow_ids)))
            flows = list(result.scalars().all())
        
        if not flows:
            from datetime import datetime, timedelta
            recent_time = datetime.utcnow() - timedelta(seconds=10)
            result = await db.execute(
                select(Flow).where(Flow.created_at >= recent_time).order_by(Flow.created_at.desc())
            )
            flows = list(result.scalars().all())
        
        relay_result = await db.execute(select(Relay).where(Relay.is_valid == True))
        relays_list = list(relay_result.scalars().all())
        known_relays = {r.ip_address for r in relays_list}
        
        if not known_relays:
            print("Warning: No relays found in database. User should refresh Tor data manually.")
        
        TOR_SPECIFIC_PORTS = [
            9001, 9030, 9050, 9051, 9150, 9151, 9100, 9101
        ]
        
        predictions = ml_classifier.predict_batch(flows, threshold=0.15)
        
        tor_flows = []
        ip_detected = 0
        port_detected = 0
        ml_detected = 0
        heuristic_detected = 0
        pattern_detected = 0
        
        for flow, (is_tor, confidence) in zip(flows, predictions):
            detection_reasons = []
            final_confidence = confidence if confidence else 0.0
            
            if flow.dst_ip in known_relays or flow.src_ip in known_relays:
                flow.is_tor_predicted = True
                final_confidence = 0.95
                ip_detected += 1
                detection_reasons.append(f"IP match (relay: {flow.dst_ip if flow.dst_ip in known_relays else flow.src_ip})")
            
            elif flow.dst_port in TOR_SPECIFIC_PORTS or flow.src_port in TOR_SPECIFIC_PORTS:
                flow.is_tor_predicted = True
                port_detected += 1
                detection_reasons.append(f"Tor port match (src: {flow.src_port}, dst: {flow.dst_port})")
                if confidence > 0.7:
                    final_confidence = min(0.9, confidence + 0.05)
                else:
                    final_confidence = max(0.75, confidence)
            
            elif is_tor:
                flow.is_tor_predicted = True
                ml_detected += 1
                detection_reasons.append(f"ML (confidence: {confidence:.3f})")
                final_confidence = confidence
            
            elif not flow.is_tor_predicted:
                if flow.entropy_score is not None and flow.entropy_score > 0.2:
                    flow.is_tor_predicted = True
                    final_confidence = max(confidence, 0.6) if confidence > 0.4 else 0.6
                    heuristic_detected += 1
                    detection_reasons.append(f"High entropy ({flow.entropy_score:.3f})")
                
                elif not flow.is_tor_predicted and flow.iat_std is not None and flow.iat_std < 0.5:
                    if flow.entropy_score is not None and flow.entropy_score > 0.1:
                        flow.is_tor_predicted = True
                        final_confidence = max(confidence, 0.55) if confidence > 0.4 else 0.55
                        heuristic_detected += 1
                        detection_reasons.append(f"Consistent IAT (std: {flow.iat_std:.3f})")
                
                elif not flow.is_tor_predicted and flow.burst_count is not None and flow.burst_count > 0:
                    if flow.packet_count and flow.packet_count > 2:
                        flow.is_tor_predicted = True
                        final_confidence = max(confidence, 0.5) if confidence > 0.4 else 0.5
                        pattern_detected += 1
                        detection_reasons.append(f"Burst pattern ({flow.burst_count} bursts)")
                
                elif not flow.is_tor_predicted and flow.entropy_score is not None and flow.entropy_score > 0.1:
                    if flow.packet_count and flow.packet_count > 1:
                        flow.is_tor_predicted = True
                        final_confidence = max(confidence, 0.5) if confidence > 0.4 else 0.5
                        heuristic_detected += 1
                        detection_reasons.append(f"Medium entropy + packets ({flow.entropy_score:.3f}, {flow.packet_count} pkts)")
            
            if not flow.is_tor_predicted:
                if flow.byte_count and flow.packet_count:
                    avg_packet_size = flow.byte_count / flow.packet_count
                    if 300 <= avg_packet_size <= 2000:
                        if flow.entropy_score and flow.entropy_score > 0.2:
                            flow.is_tor_predicted = True
                            final_confidence = max(confidence, 0.45) if confidence > 0.4 else 0.45
                            pattern_detected += 1
                            detection_reasons.append(f"Cell-like pattern (avg: {avg_packet_size:.0f} bytes)")
            
            if not flow.is_tor_predicted:
                excluded_ports = [53, 5353, 5355, 67, 68, 123]
                is_excluded = (flow.dst_port in excluded_ports or flow.src_port in excluded_ports) or \
                             (flow.dst_ip.startswith('192.168.') or flow.dst_ip.startswith('224.'))
                
                if not is_excluded and flow.protocol in ['TCP', 'UDP'] and flow.packet_count and flow.packet_count > 2:
                    if flow.dst_port >= 1024 or (flow.entropy_score and flow.entropy_score > 0.15):
                        flow.is_tor_predicted = True
                        final_confidence = max(confidence, 0.4) if confidence > 0.3 else 0.4
                        heuristic_detected += 1
                        detection_reasons.append(f"Last resort: TCP/UDP multi-packet ({flow.packet_count} pkts)")
            
            if not flow.is_tor_predicted:
                flow.tor_confidence = confidence if confidence else 0.0
            else:
                flow.tor_confidence = final_confidence
            
            if flow.is_tor_predicted:
                tor_flows.append({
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
                })
            
            db.add(flow)
        
        await db.commit()
        
        store_pcap_path(file_id, file_path, expires_in_hours=24)
        
        if tor_flows:
            correlation_engine.initialize_side_channel_analyzer(file_path, tor_flows)
        
        detected_count = len(tor_flows)
        
        return {
            "file_id": file_id,
            "flows_extracted": len(flow_ids),
            "tor_flows_detected": detected_count,
            "side_channel_ready": len(tor_flows) > 0
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing PCAP: {str(e)}")


@router.post("/analyze-flow/{flow_id}")
async def analyze_flow(
    flow_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Analyze a single flow and correlate with Tor network"""
    result = await db.execute(select(Flow).where(Flow.id == flow_id))
    flow = result.scalar_one_or_none()
    
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found")
    
    if not flow.is_tor_predicted:
        return {"message": "Flow not identified as Tor traffic", "flow_id": flow_id, "success": False}
    
    all_tor_flows_result = await db.execute(
        select(Flow).where(Flow.is_tor_predicted == True)
    )
    all_tor_flows = list(all_tor_flows_result.scalars().all())
    
    tor_flows_dict = []
    for tf in all_tor_flows:
        tor_flows_dict.append({
            'id': tf.id,
            'src_ip': tf.src_ip,
            'dst_ip': tf.dst_ip,
            'is_tor_predicted': tf.is_tor_predicted,
            'start_time': tf.start_time.isoformat() if tf.start_time else None,
            'end_time': tf.end_time.isoformat() if tf.end_time else None,
            'burst_count': tf.burst_count or 0,
            'burst_duration': tf.burst_duration or 0.0,
            'iat_mean': tf.iat_mean or 0.0,
            'iat_std': tf.iat_std or 0.0,
            'packet_count': tf.packet_count or 0
        })
    
    pcap_path = get_pcap_path_by_flow_id(flow_id)
    
    if pcap_path and os.path.exists(pcap_path):
        correlation_engine.initialize_side_channel_analyzer(pcap_path, tor_flows_dict)
    
    try:
        analysis_result = await correlation_engine.correlate_flow(
            flow, 
            pcap_path=pcap_path if pcap_path and os.path.exists(pcap_path) else None,
            all_flows=all_tor_flows,
            db=db
        )
    except Exception as e:
        return {"message": f"Analysis failed: {str(e)}", "flow_id": flow_id, "success": False}
        
    if not analysis_result:
        return {"message": "No matching exit node found", "flow_id": flow_id, "success": False}
    
    exit_result = await db.execute(
        select(Relay).where(Relay.id == analysis_result.exit_fingerprint)
    )
    exit_relay = exit_result.scalar_one_or_none()
    
    if not exit_relay:
        return {"message": "Exit relay not found in database", "flow_id": flow_id, "success": False}
    
    await guard_estimator.update_guard_estimate(
        flow,
        exit_relay,
        analysis_result.exit_match_score or 0.5,
        db
    )
    
    await db.commit()
    
    response = {
        "success": True,
        "flow_id": flow_id,
        "analysis_id": analysis_result.id,
        "exit_fingerprint": analysis_result.exit_fingerprint,
        "guard_fingerprint": analysis_result.guard_fingerprint,
        "middle_fingerprint": analysis_result.middle_fingerprint,
        "confidence": analysis_result.path_confidence,
        "exit_match_score": analysis_result.exit_match_score,
        "message": "Flow analyzed successfully"
    }
    
    if analysis_result.device_attribution_confidence is not None:
        response["device_attribution"] = {
            "confidence": analysis_result.device_attribution_confidence,
            "probable_same_device": flow.probable_same_device if flow.probable_same_device else False,
            "correlation_score": flow.device_correlation_score if flow.device_correlation_score else 0.0,
            "os_fingerprint": flow.os_fingerprint if flow.os_fingerprint else {},
            "side_channel_metadata": flow.side_channel_metadata if flow.side_channel_metadata else {}
        }
    
    return response


@router.post("/analyze-all")
async def analyze_all_flows(
    db: AsyncSession = Depends(get_db)
):
    """Analyze all Tor-detected flows"""
    # Get all Tor flows
    result = await db.execute(
        select(Flow).where(Flow.is_tor_predicted == True)
    )
    flows = list(result.scalars().all())
    
    # Try to get PCAP path for side-channel analysis
    pcap_path = None
    if flows:
        # Try to get PCAP path from the first flow (they should all be from same PCAP)
        from database.pcap_storage import get_pcap_path_by_flow_id
        pcap_path = get_pcap_path_by_flow_id(flows[0].id)
        if pcap_path and os.path.exists(pcap_path):
            # Initialize side-channel analyzer
            tor_flows_dict = []
            for f in flows:
                tor_flows_dict.append({
                    'id': f.id,
                    'src_ip': f.src_ip,
                    'dst_ip': f.dst_ip,
                    'is_tor_predicted': f.is_tor_predicted,
                    'start_time': f.start_time.isoformat() if f.start_time else None,
                    'end_time': f.end_time.isoformat() if f.end_time else None,
                    'burst_count': f.burst_count or 0,
                    'burst_duration': f.burst_duration or 0.0,
                    'iat_mean': f.iat_mean or 0.0,
                    'iat_std': f.iat_std or 0.0,
                    'packet_count': f.packet_count or 0
                })
            correlation_engine.initialize_side_channel_analyzer(pcap_path, tor_flows_dict)
    
    results = []
    errors = []
    for flow in flows:
        try:
            analysis_result = await correlation_engine.correlate_flow(
                flow,
                pcap_path=pcap_path if pcap_path and os.path.exists(pcap_path) else None,
                all_flows=flows
            )
            if analysis_result:
                results.append({
                    "flow_id": flow.id,
                    "analysis_id": analysis_result.id,
                    "exit_fingerprint": analysis_result.exit_fingerprint,
                    "confidence": analysis_result.path_confidence
                })
            else:
                errors.append(f"Flow {flow.id[:8]}...: No exit match found")
        except Exception as e:
            error_msg = f"Error analyzing flow {flow.id[:8]}...: {str(e)}"
            errors.append(error_msg)
    
    return {
        "total_flows": len(flows),
        "analyzed": len(results),
        "results": results,
        "errors": errors[:10] if errors else []
    }


@router.get("/flows")
async def get_flows(
    skip: int = 0,
    limit: int = 100,
    tor_only: bool = False,
    db: AsyncSession = Depends(get_db)
):
    """Get flows with pagination"""
    query = select(Flow)
    
    if tor_only:
        query = query.where(Flow.is_tor_predicted == True)
    
    query = query.offset(skip).limit(limit).order_by(Flow.start_time.desc())
    
    result = await db.execute(query)
    flows = list(result.scalars().all())
    
    return {
        "flows": [
            {
                "id": f.id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "src_port": f.src_port,
                "dst_port": f.dst_port,
                "protocol": f.protocol,
                "start_time": f.start_time.isoformat() if f.start_time else None,
                "is_tor": f.is_tor_predicted,
                "tor_confidence": f.tor_confidence
            }
            for f in flows
        ],
        "total": len(flows)
    }


@router.delete("/flows/clear-all")
async def clear_all_flows(
    db: AsyncSession = Depends(get_db)
):
    """Delete all flows from the database"""
    try:
        count_result = await db.execute(select(func.count(Flow.id)))
        total_count = count_result.scalar() or 0
        
        delete_stmt = delete(Flow)
        await db.execute(delete_stmt)
        await db.commit()
        
        return {
            "success": True,
            "message": f"Successfully deleted {total_count} flows from the database",
            "deleted_count": total_count
        }
    except Exception as e:
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"Error clearing flows: {str(e)}")


@router.get("/relays")
async def get_relays(
    skip: int = 0,
    limit: int = 100,
    is_exit: Optional[bool] = None,
    is_guard: Optional[bool] = None,
    db: AsyncSession = Depends(get_db)
):
    """Get Tor relays"""
    query = select(Relay)
    
    if is_exit is not None:
        query = query.where(Relay.is_exit == is_exit)
    if is_guard is not None:
        query = query.where(Relay.is_guard == is_guard)
    
    query = query.offset(skip).limit(limit)
    
    result = await db.execute(query)
    relays = list(result.scalars().all())
    
    return {
        "relays": [
            {
                "id": r.id,
                "nickname": r.nickname,
                "ip_address": r.ip_address,
                "port": r.port,
                "is_guard": r.is_guard,
                "is_exit": r.is_exit,
                "bandwidth": r.bandwidth,
                "country": r.country,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None
            }
            for r in relays
        ],
        "total": len(relays)
    }


@router.get("/relays/map")
async def get_relay_map(
    db: AsyncSession = Depends(get_db)
):
    """Get Tor network map for visualization - uses cached data when available"""
    from database.connection import redis_client
    
    if redis_client:
        try:
            cached = await redis_client.get("tor:relay_map")
            if cached:
                import json
                cached_data = json.loads(cached)
                # Only return cached data if it has nodes
                if cached_data.get("nodes") and len(cached_data["nodes"]) > 0:
                    print("Returning cached relay map data")
                    return cached_data
        except Exception as e:
            print(f"Error reading cached relay map: {e}")
            pass
    
    # Try to get valid relays first, fall back to all relays if none are marked valid
    result = await db.execute(
        select(Relay).where(Relay.is_valid == True)
    )
    relays = list(result.scalars().all())
    
    # If no valid relays found, try getting all relays (might be a flag issue)
    if not relays:
        result_all = await db.execute(select(Relay))
        relays = list(result_all.scalars().all())
    
    if not relays:
        # Return empty structure with message
        return {
            "nodes": [],
            "edges": [],
            "message": "No relays found. Click 'Refresh Tor Data' in the dashboard to load Tor network data.",
            "total": 0
        }
    
    id_set = {r.id for r in relays}
    try:
        ge_result = await db.execute(select(GuardEstimate))
        guard_estimates = list(ge_result.scalars().all())
    except Exception:
        guard_estimates = []
    guard_conf = {}
    for ge in guard_estimates:
        val = ge.confidence if ge.confidence is not None else ge.posterior_probability
        if val is not None:
            guard_conf[ge.guard_fingerprint] = float(val)
    
    nodes = []
    for r in relays:
        n_conf = guard_conf.get(r.id) if r.is_guard else (1.0 if r.is_valid else 0.6)
        nodes.append({
            "id": r.id,
            "label": r.nickname or r.id[:8],
            "ip": r.ip_address,
            "type": "guard" if r.is_guard else ("exit" if r.is_exit else "middle"),
            "bandwidth": r.bandwidth or 0,
            "country": r.country or "Unknown",
            "confidence": n_conf
        })
    
    edges = []
    seen = set()
    import json
    for r in relays:
        if r.family:
            try:
                fam = json.loads(r.family)
                if isinstance(fam, list):
                    for fid in fam:
                        if fid in id_set and r.id != fid:
                            key = (r.id, fid, "family")
                            if key not in seen:
                                edges.append({"source": r.id, "target": fid, "type": "family", "confidence": 0.9})
                                seen.add(key)
            except Exception:
                pass
    
    try:
        ar_result = await db.execute(
            select(AnalysisResult).order_by(AnalysisResult.analysis_timestamp.desc()).limit(1000)
        )
        analysis_list = list(ar_result.scalars().all())
    except Exception:
        analysis_list = []
    for ar in analysis_list:
        src = ar.guard_fingerprint
        dst = ar.exit_fingerprint
        if src and dst and src in id_set and dst in id_set:
            key = (src, dst, "analysis")
            if key not in seen:
                c = ar.path_confidence if ar.path_confidence is not None else ar.exit_match_score
                edges.append({
                    "source": src,
                    "target": dst,
                    "type": "analysis",
                    "confidence": float(c) if c is not None else 0.7
                })
                seen.add(key)
    
    map_data = {
        "nodes": nodes,
        "edges": edges,
        "total": len(relays)
    }
    
    # Cache for 30 minutes (1800 seconds)
    if redis_client:
        try:
            import json
            await redis_client.setex("tor:relay_map", 1800, json.dumps(map_data))
            print(f"Cached relay map with {len(relays)} relays for 30 minutes")
        except Exception as e:
            print(f"Error caching relay map: {e}")
            pass
    
    return map_data


@router.get("/analysis-results")
async def get_analysis_results(
    flow_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: AsyncSession = Depends(get_db)
):
    """Get analysis results"""
    query = select(AnalysisResult)
    
    if flow_id:
        query = query.where(AnalysisResult.flow_id == flow_id)
    
    query = query.offset(skip).limit(limit).order_by(AnalysisResult.analysis_timestamp.desc())
    
    result = await db.execute(query)
    results = list(result.scalars().all())
    
    return {
        "results": [
            {
                "id": r.id,
                "flow_id": r.flow_id,
                "exit_fingerprint": r.exit_fingerprint,
                "guard_fingerprint": r.guard_fingerprint,
                "middle_fingerprint": r.middle_fingerprint,
                "exit_match_score": r.exit_match_score,
                "path_confidence": r.path_confidence,
                "guard_confidence": r.guard_confidence,
                "path_reasoning": r.path_reasoning,
                "device_attribution_confidence": r.device_attribution_confidence,
                "side_channel_correlation": r.side_channel_correlation,
                "timestamp": r.analysis_timestamp.isoformat() if r.analysis_timestamp else None
            }
            for r in results
        ],
        "total": len(results)
    }


@router.get("/guard-estimates")
async def get_guard_estimates(
    limit: int = 10,
    db: AsyncSession = Depends(get_db)
):
    """Get top guard estimates"""
    top_guards = await guard_estimator.get_top_guards(db, limit)
    
    return {
        "guards": [
            {
                "fingerprint": relay.id,
                "nickname": relay.nickname,
                "ip_address": relay.ip_address,
                "posterior_probability": estimate.posterior_probability,
                "confidence": estimate.confidence,
                "supporting_flows": estimate.supporting_flows_count
            }
            for estimate, relay in top_guards
        ]
    }


@router.get("/reconstruct-path/{flow_id}")
async def reconstruct_path(
    flow_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Reconstruct guard->middle->exit path for a flow"""
    # Get analysis result
    query = (
        select(AnalysisResult)
        .where(AnalysisResult.flow_id == flow_id)
        .order_by(AnalysisResult.analysis_timestamp.desc())
        .limit(1)
    )
    result = await db.execute(query)
    analysis = result.scalar_one_or_none()
    
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis result not found")
    
    # Get relay details
    relays = {}
    for fingerprint in [analysis.guard_fingerprint, analysis.middle_fingerprint, analysis.exit_fingerprint]:
        if fingerprint:
            relay_result = await db.execute(select(Relay).where(Relay.id == fingerprint))
            relay = relay_result.scalar_one_or_none()
            if relay:
                relays[fingerprint] = {
                    "id": relay.id,
                    "nickname": relay.nickname,
                    "ip_address": relay.ip_address,
                    "country": relay.country,
                    "bandwidth": relay.bandwidth
                }
    
    # Build reasoning (recompute if missing)
    reasoning = analysis.path_reasoning or {}
    try:
        if not reasoning or 'confidence_breakdown' not in reasoning:
            exit_similarity = float(analysis.exit_match_score or analysis.timing_correlation or 0.0)
            guard_conf = float(analysis.guard_confidence or 0.0)
            device_conf = float(analysis.device_attribution_confidence) if analysis.device_attribution_confidence is not None else None
            base_blend = 0.85 if device_conf is not None else 1.0
            device_blend = 0.15 if device_conf is not None else 0.0
            low_reasons = []
            if exit_similarity < 0.4:
                low_reasons.append('weak exit timing similarity')
            if guard_conf < 0.5:
                low_reasons.append('low guard confidence')
            # Flow-derived reasons
            flow_result = await db.execute(select(Flow).where(Flow.id == analysis.flow_id))
            flow = flow_result.scalar_one_or_none()
            if flow:
                if (flow.packet_count or 0) < 100:
                    low_reasons.append('limited packet count')
                if (flow.burst_count or 0) < 2:
                    low_reasons.append('insufficient burst activity')
            if device_conf is None:
                low_reasons.append('no side-channel evidence')
            elif device_conf < 0.5:
                low_reasons.append('weak side-channel corroboration')
            reasoning = {
                'exit_selection': 'IP address match' if exit_similarity >= 0.9 else ('Fallback selection' if exit_similarity <= 0.25 else 'DTW timing correlation'),
                'confidence_breakdown': {
                    'exit_similarity': exit_similarity,
                    'guard_confidence': guard_conf,
                    'device_attribution_confidence': device_conf if device_conf is not None else None,
                    'weights': {
                        'exit': 0.7,
                        'guard': 0.3,
                        'base_blend': base_blend,
                        'device_blend': device_blend
                    },
                    'final_confidence': analysis.path_confidence
                },
                'low_confidence_reasons': low_reasons
            }
    except Exception:
        pass
    
    return {
        "flow_id": flow_id,
        "path": {
            "guard": relays.get(analysis.guard_fingerprint) if analysis.guard_fingerprint else None,
            "middle": relays.get(analysis.middle_fingerprint) if analysis.middle_fingerprint else None,
            "exit": relays.get(analysis.exit_fingerprint) if analysis.exit_fingerprint else None
        },
        "confidence": analysis.path_confidence,
        "reasoning": reasoning
    }


@router.get("/generate-report")
async def generate_report(
    flow_ids: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    """Generate PDF report"""
    query = select(AnalysisResult)
    
    if flow_ids:
        flow_id_list = flow_ids.split(",")
        query = query.where(AnalysisResult.flow_id.in_(flow_id_list))
    
    result = await db.execute(query)
    results = list(result.scalars().all())
    
    if not results:
        raise HTTPException(status_code=404, detail="No analysis results found")
    
    # Build relay metadata for overview enrichment
    fingerprints = set()
    for r in results:
        if r.exit_fingerprint:
            fingerprints.add(r.exit_fingerprint)
        if r.guard_fingerprint:
            fingerprints.add(r.guard_fingerprint)
        if r.middle_fingerprint:
            fingerprints.add(r.middle_fingerprint)
    relay_metadata = {}
    if fingerprints:
        relays_res = await db.execute(select(Relay).where(Relay.id.in_(list(fingerprints))))
        for relay in relays_res.scalars().all():
            relay_metadata[relay.id] = {
                "nickname": relay.nickname or "",
                "ip_address": relay.ip_address or "",
                "country": relay.country or ""
            }
    
    report_id = str(uuid.uuid4())
    report_path = os.path.join(settings.UPLOAD_DIR, f"report_{report_id}.pdf")
    
    report_generator.generate_report(results, report_path, include_signature=True, session_name=None, relay_metadata=relay_metadata)
    
    return FileResponse(
        report_path,
        media_type="application/pdf",
        filename=f"tor_analysis_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )


@router.post("/refresh-tor-data")
async def refresh_tor_data():
    """Manually refresh Tor network data (forces refresh regardless of cache)"""
    try:
        print("Starting manual Tor data refresh (forced)...")
        await tor_collector.collect_all(force=True)
        await tor_collector.cache_consensus()
        
        # Clear all Tor-related caches
        from database.connection import redis_client
        if redis_client:
            try:
                # Clear relay map and other caches
                await redis_client.delete("tor:relay_map")
                await redis_client.delete("tor:relays:ip_addresses")
                print("Cleared Tor data caches")
            except:
                pass
        
        from database.connection import AsyncSessionLocal
        from sqlalchemy import select, func
        async with AsyncSessionLocal() as db:
            result_all = await db.execute(select(func.count(Relay.id)))
            total_count = result_all.scalar() or 0
            
            result_valid = await db.execute(select(func.count(Relay.id)).where(Relay.is_valid == True))
            valid_count = result_valid.scalar() or 0
            
            result_guards = await db.execute(select(func.count(Relay.id)).where(Relay.is_guard == True))
            guard_count = result_guards.scalar() or 0
            
            result_exits = await db.execute(select(func.count(Relay.id)).where(Relay.is_exit == True))
            exit_count = result_exits.scalar() or 0
            
            result_middle = await db.execute(
                select(func.count(Relay.id)).where(
                    (Relay.is_guard == False) & 
                    (Relay.is_exit == False) & 
                    (Relay.is_valid == True)
                )
            )
            middle_count = result_middle.scalar() or 0
            
            relay_count = valid_count if valid_count > 0 else total_count
        
        return {
            "message": "Tor data refreshed successfully",
            "relays_loaded": relay_count,
            "total_relays": total_count,
            "guards": guard_count,
            "exits": exit_count,
            "middle": middle_count,
            "valid": valid_count,
            "success": True
        }
    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        error_msg = str(e)
        print(f"ERROR refreshing Tor data: {error_msg}")
        print(f"Full traceback:\n{error_details}")
        
        # Provide more helpful error message
        if "ASN" in error_msg or "asn" in error_msg.lower():
            detail_msg = f"ASN parsing error: {error_msg}. Check server logs for details."
        elif "timeout" in error_msg.lower():
            detail_msg = f"Timeout error: {error_msg}. The Onionoo API may be slow."
        elif "500" in error_msg or "status" in error_msg.lower():
            detail_msg = f"API error: {error_msg}. Check server logs for details."
        else:
            detail_msg = f"Error refreshing Tor data: {error_msg}. Check server logs for full details."
        
        raise HTTPException(
            status_code=500,
            detail=detail_msg
        )


@router.post("/start-live-capture")
async def start_live_capture(
    interface: Optional[str] = None,
    duration: int = 60,
    filter_str: Optional[str] = None
):
    """Start live Tor traffic capture"""
    try:
        live_capture = get_live_capture()
        
        if live_capture.capturing:
            return {
                "error": "Capture already in progress",
                "status": live_capture.get_status()
            }
        
        output_path = live_capture.start_capture(
            interface=interface,
            duration=duration,
            filter_str=filter_str
        )
        
        return {
            "success": True,
            "message": "Live capture started",
            "output_path": output_path,
            "duration": duration,
            "status": live_capture.get_status()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error starting capture: {str(e)}")


@router.post("/stop-live-capture")
async def stop_live_capture(db: AsyncSession = Depends(get_db)):
    """Stop live capture, process PCAP, and return results"""
    try:
        live_capture = get_live_capture()
        
        if not live_capture.capturing:
            return {
                "error": "No capture in progress",
                "status": live_capture.get_status()
            }
        
        output_path = live_capture.stop_capture()
        status = live_capture.get_status()
        
        if output_path and os.path.exists(output_path):
            # Just return the file location - no automatic processing
            pcap_filename = os.path.basename(output_path)
            pcap_relative_path = f"/uploads/{pcap_filename}"
            absolute_path = os.path.abspath(output_path)
            
            return {
                "success": True,
                "message": f"Capture stopped and saved. PCAP file ready for upload.",
                "pcap_path": pcap_relative_path,
                "pcap_absolute_path": absolute_path,
                "pcap_filename": pcap_filename,
                "packet_count": status.get("packet_count", 0),
                "tor_packet_count": status.get("tor_packet_count", 0),
                "file_location": f"File saved to: {absolute_path}",
                "auto_processed": False
            }
        else:
            return {
                "success": False,
                "message": "Capture stopped but no packets captured",
                "status": status
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error stopping capture: {str(e)}")


@router.get("/live-capture-status")
async def get_live_capture_status():
    """Get current live capture status"""
    live_capture = get_live_capture()
    return live_capture.get_status()


@router.get("/network-interfaces")
async def get_network_interfaces():
    """Get list of available network interfaces"""
    try:
        live_capture = get_live_capture()
        interfaces = live_capture.get_available_interfaces()
        
        from utils.tor_detector import check_tor_running, check_tor_installed, check_tor_browser_running, get_tor_socks_port
        
        tor_running, tor_message = check_tor_running()
        tor_browser_running = check_tor_browser_running()
        tor_port = get_tor_socks_port()
        tor_installed, install_msg = check_tor_installed()
        
        return {
            "interfaces": interfaces,
            "count": len(interfaces),
            "tor_running": tor_running,
            "tor_message": tor_message,
            "tor_browser_running": tor_browser_running,
            "tor_socks_port": tor_port,
            "tor_installed": tor_installed,
            "install_message": install_msg,
            "recommendation": "Tor is not installed. Please install Tor Browser from https://www.torproject.org/download/" if not tor_installed else ("Tor is installed but not running. Start Tor Browser to generate traffic." if not tor_running else "Tor is running - you can start capturing")
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting interfaces: {str(e)}")


@router.get("/tor-status")
async def get_tor_status():
    """Check if Tor is running on the system"""
    try:
        from utils.tor_detector import check_tor_running, check_tor_installed, check_tor_browser_running, get_tor_socks_port
        
        tor_running, tor_message = check_tor_running()
        tor_browser_running = check_tor_browser_running()
        tor_port = get_tor_socks_port()
        tor_installed, install_msg = check_tor_installed()
        
        # If Tor is running, it must be installed (update installed status)
        if tor_running and not tor_installed:
            # If we detected Tor running but installation check failed, 
            # it might be a portable installation or in a non-standard location
            # Mark as installed since it's clearly working
            tor_installed = True
            install_msg = "Tor is running (detected via process/port)"
        
        # Generate helpful recommendation
        if not tor_running:
            if not tor_installed:
                recommendation = (
                    "Tor is not installed. "
                    "Please install Tor Browser from https://www.torproject.org/download/ "
                    "or install Tor service for your operating system."
                )
            else:
                recommendation = (
                    "Tor is installed but not running. "
                    "Please start Tor Browser or Tor service to generate traffic for analysis."
                )
        else:
            recommendation = "Tor is running - you can start capturing traffic"
        
        return {
            "tor_running": tor_running,
            "tor_message": tor_message,
            "tor_browser_running": tor_browser_running,
            "tor_socks_port": tor_port,
            "tor_installed": tor_installed,
            "install_message": install_msg,
            "recommendation": recommendation
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error checking Tor status: {str(e)}")


@router.post("/generate-tor-traffic")
async def generate_tor_traffic():
    """Generate test Tor traffic to help test the capture system"""
    try:
        success, message = generate_test_tor_traffic()
        return {
            "success": success,
            "message": message
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating Tor traffic: {str(e)}")


@router.post("/auto-capture-and-analyze")
async def auto_capture_and_analyze(
    duration: int = 60,
    interface: Optional[str] = None,
    db: AsyncSession = Depends(get_db)
):
    # FORCE 60 seconds - always use 60 seconds
    duration = 60
    """
    Automatically capture Tor traffic and analyze it
    This is the main endpoint for users without PCAP files
    """
    try:
        # Check permissions
        from utils.capture_helper import check_capture_permissions, get_recommended_interface
        try:
            has_permission, perm_message = check_capture_permissions()
        except AttributeError:
            has_permission, perm_message = True, "Windows capture: ensure Npcap is installed and run as Administrator for best results"
        
        if not has_permission:
            raise HTTPException(
                status_code=403,
                detail=perm_message
            )
        
        live_capture = get_live_capture()
        
        if live_capture.capturing:
            return {
                "error": "Capture already in progress",
                "status": live_capture.get_status()
            }
        
        # Auto-detect interface if not provided
        if not interface:
            interface = get_recommended_interface()
        
        # Start capture
        output_path = live_capture.start_capture(
            interface=interface,
            duration=duration
        )
        
        return {
            "success": True,
            "message": f"Started automatic Tor traffic capture for {duration} seconds",
            "output_path": output_path,
            "duration": duration,
            "interface": interface,
            "status": "capturing"
        }
    except HTTPException:
        raise
    except PermissionError:
        import platform
        os_name = platform.system()
        if os_name == 'Windows':
            msg = "Permission denied. On Windows, install Npcap and run the app with Administrator privileges, or upload a PCAP file instead."
        else:
            msg = "Permission denied. Live capture requires root privileges or CAP_NET_RAW capability. Run with sudo or upload a PCAP file instead."
        raise HTTPException(status_code=403, detail=msg)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error starting capture: {str(e)}")


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time updates"""
    from database.connection import AsyncSessionLocal, get_redis
    await websocket.accept()
    
    try:
        while True:
            # Send periodic updates
            import asyncio
            await asyncio.sleep(5)
            
            # Get latest stats
            async with AsyncSessionLocal() as db:
                flow_count = await db.execute(select(func.count(Flow.id)))
                tor_flow_count = await db.execute(
                    select(func.count(Flow.id)).where(Flow.is_tor_predicted == True)
                )
                redis = await get_redis()
                refresh_status = None
                refresh_progress = None
                if redis:
                    try:
                        refresh_status = await redis.get("tor:refresh:status")
                        refresh_progress = await redis.get("tor:refresh:progress")
                    except Exception:
                        pass
                payload = {
                    "type": "stats",
                    "total_flows": flow_count.scalar(),
                    "tor_flows": tor_flow_count.scalar(),
                    "timestamp": datetime.now().isoformat()
                }
                if refresh_status:
                    payload["refresh_status"] = refresh_status
                if refresh_progress:
                    try:
                        import json
                        payload["refresh_progress"] = json.loads(refresh_progress)
                    except Exception:
                        payload["refresh_progress"] = {"raw": refresh_progress}
                await websocket.send_json(payload)
    
    except WebSocketDisconnect:
        pass

