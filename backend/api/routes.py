from fastapi import APIRouter, UploadFile, File, HTTPException, Depends, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, delete
from typing import List, Optional
from pydantic import BaseModel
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
from database.connection import get_redis

router = APIRouter()

flow_processor = FlowProcessor()
ml_classifier = TorFlowClassifier()
correlation_engine = CorrelationEngine()
guard_estimator = GuardEstimator()
report_generator = ReportGenerator()
tor_collector = TorCollector()

_system_state = {"pcap": None, "tor_refresh": None, "server_time": None}

async def _process_pcap_job(file_id: str, file_path: str, filename: str):
    try:
        from database.connection import AsyncSessionLocal, get_redis
        async with AsyncSessionLocal() as db:
            redis = await get_redis()
            flow_ids = await flow_processor.process_pcap(file_path, db_session=db)
            flows = []
            if flow_ids:
                result = await db.execute(select(Flow).where(Flow.id.in_(flow_ids)))
                flows = list(result.scalars().all())
            relay_result = await db.execute(select(Relay).where(Relay.is_valid == True))
            relays_list = list(relay_result.scalars().all())
            known_relays = {r.ip_address for r in relays_list}
            TOR_SPECIFIC_PORTS = [9001, 9030, 9050, 9051, 9150, 9151, 9100, 9101]
            predictions = ml_classifier.predict_batch(flows, threshold=0.15)
            tor_flows = []
            for flow, (is_tor, confidence) in zip(flows, predictions):
                final_confidence = confidence if confidence else 0.0
                if flow.dst_ip in known_relays or flow.src_ip in known_relays:
                    flow.is_tor_predicted = True
                    final_confidence = 0.95
                elif flow.dst_port in TOR_SPECIFIC_PORTS or flow.src_port in TOR_SPECIFIC_PORTS:
                    flow.is_tor_predicted = True
                    if confidence > 0.7:
                        final_confidence = min(0.9, confidence + 0.05)
                    else:
                        final_confidence = max(0.75, confidence)
                elif is_tor:
                    flow.is_tor_predicted = True
                    final_confidence = confidence
                elif not flow.is_tor_predicted:
                    if flow.entropy_score is not None and flow.entropy_score > 0.2:
                        flow.is_tor_predicted = True
                        final_confidence = max(confidence, 0.6) if confidence > 0.4 else 0.6
                    elif not flow.is_tor_predicted and flow.iat_std is not None and flow.iat_std < 0.5:
                        if flow.entropy_score is not None and flow.entropy_score > 0.1:
                            flow.is_tor_predicted = True
                            final_confidence = max(confidence, 0.55) if confidence > 0.4 else 0.55
                    elif not flow.is_tor_predicted and flow.burst_count is not None and flow.burst_count > 0:
                        if flow.packet_count and flow.packet_count > 2:
                            flow.is_tor_predicted = True
                            final_confidence = max(confidence, 0.5) if confidence > 0.4 else 0.5
                    elif not flow.is_tor_predicted and flow.entropy_score is not None and flow.entropy_score > 0.1:
                        if flow.packet_count and flow.packet_count > 1:
                            flow.is_tor_predicted = True
                            final_confidence = max(confidence, 0.5) if confidence > 0.4 else 0.5
                if not flow.is_tor_predicted:
                    if flow.byte_count and flow.packet_count:
                        avg_packet_size = flow.byte_count / flow.packet_count
                        if 300 <= avg_packet_size <= 2000:
                            if flow.entropy_score and flow.entropy_score > 0.2:
                                flow.is_tor_predicted = True
                                final_confidence = max(confidence, 0.45) if confidence > 0.4 else 0.45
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
            try:
                if redis:
                    import json
                    await redis.setex("pcap:processing", 900, json.dumps({
                        "status": "done",
                        "file_id": file_id,
                        "flows_extracted": len(flow_ids),
                        "tor_flows_detected": detected_count,
                        "finished_at": datetime.utcnow().isoformat()
                    }))
                _system_state["pcap"] = {
                    "status": "done",
                    "file_id": file_id,
                    "flows_extracted": len(flow_ids),
                    "tor_flows_detected": detected_count,
                    "finished_at": datetime.utcnow().isoformat()
                }
            except Exception:
                pass
    except Exception as e:
        try:
            from database.connection import get_redis
            redis = await get_redis()
            if redis:
                import json
                await redis.setex("pcap:processing", 900, json.dumps({
                    "status": "error",
                    "file_id": file_id,
                    "message": str(e),
                    "finished_at": datetime.utcnow().isoformat()
                }))
            _system_state["pcap"] = {
                "status": "error",
                "file_id": file_id,
                "message": str(e),
                "finished_at": datetime.utcnow().isoformat()
            }
        except Exception:
            pass


@router.post("/upload-pcap")
async def upload_pcap(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    async_process: bool = False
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
        redis = await get_redis()
        if redis:
            try:
                import json
                await redis.setex("pcap:processing", 3600, json.dumps({
                    "status": "processing",
                    "file_id": file_id,
                    "filename": file.filename,
                    "started_at": datetime.utcnow().isoformat()
                }))
            except Exception:
                pass
        _system_state["pcap"] = {
            "status": "processing",
            "file_id": file_id,
            "filename": file.filename,
            "started_at": datetime.utcnow().isoformat()
        }
        if async_process:
            import asyncio as aio
            aio.create_task(_process_pcap_job(file_id, file_path, file.filename))
            return {
                "accepted": True,
                "status": "processing",
                "file_id": file_id,
                "message": "Upload accepted and processing started"
            }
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
        
        if redis:
            try:
                import json
                await redis.setex("pcap:processing", 900, json.dumps({
                    "status": "done",
                    "file_id": file_id,
                    "flows_extracted": len(flow_ids),
                    "tor_flows_detected": detected_count,
                    "finished_at": datetime.utcnow().isoformat()
                }))
            except Exception:
                pass
        else:
            _system_state["pcap"] = {
                "status": "done",
                "file_id": file_id,
                "flows_extracted": len(flow_ids),
                "tor_flows_detected": detected_count,
                "finished_at": datetime.utcnow().isoformat()
            }
        return {
            "file_id": file_id,
            "flows_extracted": len(flow_ids),
            "tor_flows_detected": detected_count,
            "side_channel_ready": len(tor_flows) > 0
        }
    
    except Exception as e:
        try:
            redis = await get_redis()
            if redis:
                import json
                await redis.setex("pcap:processing", 900, json.dumps({
                    "status": "error",
                    "file_id": file_id,
                    "message": str(e),
                    "finished_at": datetime.utcnow().isoformat()
                }))
            else:
                _system_state["pcap"] = {
                    "status": "error",
                    "file_id": file_id,
                    "message": str(e),
                    "finished_at": datetime.utcnow().isoformat()
                }
        except Exception:
            pass
        raise HTTPException(status_code=500, detail=f"Error processing PCAP: {str(e)}")

class AnalyzeAsyncRequest(BaseModel):
    flow_ids: List[str]
    defer_persist: bool = True
    skip_side_channel: bool = True
    concurrency: Optional[int] = None
    fast_mode: bool = False

@router.post("/analyze-flows-async")
async def analyze_flows_async(
    req: AnalyzeAsyncRequest,
    db: AsyncSession = Depends(get_db)
):
    ids = list(set(req.flow_ids or []))
    if not ids:
        raise HTTPException(status_code=400, detail="No flow IDs provided")
    import uuid as _uuid
    job_id = str(_uuid.uuid4())
    redis = await get_redis()
    initial = {"status": "running", "total": len(ids), "done": 0, "failed": 0, "job_id": job_id, "errors": []}
    if redis:
        try:
            import json
            await redis.setex(f"analysis:job:{job_id}", 1800, json.dumps(initial))
        except Exception:
            pass
    else:
        if "_analysis_jobs" not in _system_state:
            _system_state["_analysis_jobs"] = {}
        _system_state["_analysis_jobs"][job_id] = initial
    async def _run():
        from database.connection import AsyncSessionLocal
        async with AsyncSessionLocal() as pdb:
            flows_result = await pdb.execute(select(Flow).where(Flow.id.in_(ids)))
            flows_all = list(flows_result.scalars().all())
            flows = [f for f in flows_all if f.is_tor_predicted]
            # Adjust total to Tor-only to avoid counting non-Tor as failed
            initial["total"] = len(flows)
            def _add_error(info):
                try:
                    errs = initial.get("errors") or []
                    if len(errs) < 12:
                        errs.append(info)
                        initial["errors"] = errs
                except Exception:
                    pass
            if redis:
                try:
                    import json
                    await redis.setex(f"analysis:job:{job_id}", 1800, json.dumps(initial))
                except Exception:
                    pass
            else:
                _system_state["_analysis_jobs"][job_id] = initial
            all_tor_flows = []
            pcap_paths = {}
            for f in flows:
                try:
                    pcap_paths[f.id] = get_pcap_path_by_flow_id(f.id)
                except Exception:
                    pcap_paths[f.id] = None
            import asyncio as aio
            max_workers = req.concurrency if isinstance(req.concurrency, int) and req.concurrency > 0 else None
            if max_workers is None:
                try:
                    import os as _os
                    cpu = _os.cpu_count() or 4
                    max_workers = max(4, min((16 if req.fast_mode else 12), cpu * (3 if req.fast_mode else 2)))
                except Exception:
                    max_workers = 8 if req.fast_mode else 6
            sem = aio.Semaphore(max_workers)
            async def analyze_one(f: Flow):
                nonlocal initial
                nonlocal all_tor_flows
                try:
                    async with AsyncSessionLocal() as sdb:
                        pf_res = await sdb.execute(select(Flow).where(Flow.id == f.id))
                        pf = pf_res.scalar_one_or_none()
                        if not pf or not pf.is_tor_predicted:
                            initial["failed"] += 1
                            _add_error({"flow_id": f.id, "stage": "precheck", "error": "not_tor"})
                            return
                        pcap_path = pcap_paths.get(f.id)
                        if (not req.skip_side_channel) and pcap_path and os.path.exists(pcap_path):
                            try:
                                if not all_tor_flows:
                                    atf_res = await sdb.execute(select(Flow).where(Flow.is_tor_predicted == True))
                                    all_tor_flows = list(atf_res.scalars().all())
                                tor_flows_dict_global = [{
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
                                } for tf in all_tor_flows]
                                correlation_engine.initialize_side_channel_analyzer(pcap_path, tor_flows_dict_global)
                            except Exception:
                                pass
                        ar = await correlation_engine.correlate_flow(
                            pf,
                            pcap_path=(pcap_path if ((not req.skip_side_channel) and pcap_path and os.path.exists(pcap_path)) else None),
                            all_flows=all_tor_flows,
                            db=sdb,
                            fast_mode=req.fast_mode
                        )
                        if not ar:
                            initial["failed"] += 1
                            _add_error({"flow_id": f.id, "stage": "correlate", "error": "no_result"})
                            return
                        try:
                            er = await sdb.execute(select(Relay).where(Relay.id == ar.exit_fingerprint))
                            exit_relay = er.scalar_one_or_none()
                        except Exception:
                            exit_relay = None
                        if req.defer_persist and exit_relay:
                            try:
                                await guard_estimator.update_guard_estimate(pf, exit_relay, ar.exit_match_score or 0.5, sdb)
                            except Exception:
                                pass
                        try:
                            await sdb.commit()
                        except Exception:
                            try:
                                await sdb.rollback()
                            except Exception:
                                pass
                    initial["done"] += 1
                except Exception as e:
                    initial["failed"] += 1
                    try:
                        print("analysis_error", f.id, str(e))
                    except Exception:
                        pass
                    _add_error({"flow_id": f.id, "stage": "exception", "error": str(e)[:200]})
                finally:
                    try:
                        total_processed = (initial.get("done", 0) + initial.get("failed", 0))
                        if (total_processed % 3) == 0 or initial.get("status") == "complete":
                            if redis:
                                import json
                                await redis.setex(f"analysis:job:{job_id}", 1800, json.dumps(initial))
                            else:
                                _system_state["_analysis_jobs"][job_id] = initial
                    except Exception:
                        pass
            async def wrapped(f):
                async with sem:
                    return await analyze_one(f)
            if flows:
                await aio.gather(*[wrapped(f) for f in flows], return_exceptions=False)
            try:
                await pdb.commit()
            except Exception:
                try:
                    await pdb.rollback()
                except Exception:
                    pass
            initial["status"] = "complete"
            try:
                if redis:
                    import json
                    await redis.setex(f"analysis:job:{job_id}", 1800, json.dumps(initial))
                else:
                    _system_state["_analysis_jobs"][job_id] = initial
            except Exception:
                pass
    import asyncio as aio
    aio.create_task(_run())
    return {"job_id": job_id, "status": "running", "total": len(ids)}

@router.get("/analysis/job-status/{job_id}")
async def analysis_job_status(job_id: str):
    redis = await get_redis()
    if redis:
        try:
            js = await redis.get(f"analysis:job:{job_id}")
            if js:
                import json
                return json.loads(js)
        except Exception:
            pass
    state = (_system_state.get("_analysis_jobs") or {}).get(job_id)
    if state:
        return state
    raise HTTPException(status_code=404, detail="Job not found")

@router.get("/initial-snapshot")
async def initial_snapshot(db: AsyncSession = Depends(get_db), request: Request = None):
    try:
        flows_total_result = await db.execute(select(func.count(Flow.id)))
        flows_total = flows_total_result.scalar() or 0
        tor_total_result = await db.execute(select(func.count(Flow.id)).where(Flow.is_tor_predicted == True))
        tor_total = tor_total_result.scalar() or 0
        results_total_result = await db.execute(select(func.count(AnalysisResult.id)))
        results_total = results_total_result.scalar() or 0
        guards_result = await db.execute(
            select(GuardEstimate).order_by(GuardEstimate.confidence.desc()).limit(5)
        )
        guards = list(guards_result.scalars().all())
        payload = {
            "flows_total": int(flows_total),
            "tor_total": int(tor_total),
            "results_total": int(results_total),
            "guards": [
                {
                    "guard_fingerprint": g.guard_fingerprint,
                    "confidence": float(g.confidence or g.posterior_probability or 0.0)
                } for g in guards
            ]
        }
        import json, hashlib
        raw = json.dumps(payload).encode("utf-8")
        etag = hashlib.md5(raw).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        resp = JSONResponse(content=payload)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=10, stale-while-revalidate=30"
        return resp
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/relays/map/refresh")
async def refresh_map_async():
    try:
        import asyncio as aio
        async def _run():
            try:
                await tor_collector.cache_consensus()
                from database.connection import get_redis
                redis = await get_redis()
                if redis:
                    await redis.setex("tor:map:refresh:status", 300, "complete")
            except Exception:
                pass
        aio.create_task(_run())
        return {"accepted": True, "status": "running"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/analyze-flow/{flow_id}")
async def analyze_flow(
    flow_id: str,
    db: AsyncSession = Depends(get_db),
    defer_persist: bool = True,
    skip_side_channel: bool = False,
    fast_mode: bool = False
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
    
    if not skip_side_channel and pcap_path and os.path.exists(pcap_path):
        correlation_engine.initialize_side_channel_analyzer(pcap_path, tor_flows_dict)
    
    try:
        analysis_result = await correlation_engine.correlate_flow(
            flow, 
            pcap_path=(pcap_path if (not skip_side_channel and pcap_path and os.path.exists(pcap_path)) else None),
            all_flows=all_tor_flows,
            db=db,
            fast_mode=fast_mode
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
    
    # Persist the analysis result immediately; defer heavier updates if requested
    try:
        await db.commit()
    except Exception:
        try:
            await db.rollback()
        except Exception:
            pass
    
    if defer_persist:
        try:
            import asyncio
            async def _persist():
                from database.connection import AsyncSessionLocal
                async with AsyncSessionLocal() as pdb:
                    try:
                        fres = await pdb.execute(select(Flow).where(Flow.id == flow_id))
                        pflow = fres.scalar_one_or_none()
                        er = await pdb.execute(select(Relay).where(Relay.id == analysis_result.exit_fingerprint))
                        pexit = er.scalar_one_or_none()
                        if pflow and pexit:
                            await guard_estimator.update_guard_estimate(
                                pflow,
                                pexit,
                                analysis_result.exit_match_score or 0.5,
                                pdb
                            )
                        await pdb.commit()
                    except Exception:
                        try:
                            await pdb.rollback()
                        except Exception:
                            pass
            asyncio.create_task(_persist())
        except Exception:
            pass
    else:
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


class AnalyzeBatchRequest(BaseModel):
    flow_ids: List[str]
    defer_persist: bool = True
    skip_side_channel: bool = True
    concurrency: Optional[int] = None
    fast_mode: bool = False

@router.post("/analyze-flows")
async def analyze_flows(
    req: AnalyzeBatchRequest,
    db: AsyncSession = Depends(get_db)
):
    ids = list(set(req.flow_ids or []))
    if not ids:
        return {"success": False, "message": "No flow IDs provided", "results": []}
    flows_result = await db.execute(select(Flow).where(Flow.id.in_(ids)))
    flows_all = list(flows_result.scalars().all())
    flows = [f for f in flows_all if f.is_tor_predicted]
    if not flows:
        return {"success": False, "message": "No matching Tor flows found", "results": []}
    all_tor_flows_result = await db.execute(select(Flow).where(Flow.is_tor_predicted == True))
    all_tor_flows = list(all_tor_flows_result.scalars().all())
    tor_flows_dict_global = [{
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
    } for tf in all_tor_flows]
    pcap_paths = {}
    for f in flows:
        try:
            pcap_paths[f.id] = get_pcap_path_by_flow_id(f.id)
        except Exception:
            pcap_paths[f.id] = None
    async def analyze_one(f: Flow):
        async with AsyncSessionLocal() as sdb:
            fres = await sdb.execute(select(Flow).where(Flow.id == f.id))
            pf = fres.scalar_one_or_none()
            if not pf or not pf.is_tor_predicted:
                return {"flow_id": f.id, "success": False, "message": "Not Tor"}
            pcap_path = pcap_paths.get(f.id)
            if (not req.skip_side_channel) and pcap_path and os.path.exists(pcap_path):
                try:
                    correlation_engine.initialize_side_channel_analyzer(pcap_path, tor_flows_dict_global)
                except Exception:
                    pass
            try:
                ar = await correlation_engine.correlate_flow(
                    pf,
                    pcap_path=(pcap_path if ((not req.skip_side_channel) and pcap_path and os.path.exists(pcap_path)) else None),
                    all_flows=all_tor_flows,
                    db=sdb,
                    fast_mode=req.fast_mode
                )
            except Exception as e:
                return {"flow_id": f.id, "success": False, "message": str(e)}
            if not ar:
                return {"flow_id": f.id, "success": False, "message": "No exit match"}
            try:
                er = await sdb.execute(select(Relay).where(Relay.id == ar.exit_fingerprint))
                exit_relay = er.scalar_one_or_none()
            except Exception:
                exit_relay = None
            if req.defer_persist and exit_relay:
                try:
                    await guard_estimator.update_guard_estimate(
                        pf,
                        exit_relay,
                        ar.exit_match_score or 0.5,
                        sdb
                    )
                except Exception:
                    pass
            try:
                await sdb.commit()
            except Exception:
                try:
                    await sdb.rollback()
                except Exception:
                    pass
            return {
                "flow_id": f.id,
                "success": True,
                "analysis_id": ar.id,
                "exit_fingerprint": ar.exit_fingerprint,
                "guard_fingerprint": ar.guard_fingerprint,
                "middle_fingerprint": ar.middle_fingerprint,
                "confidence": ar.path_confidence,
                "exit_match_score": ar.exit_match_score
            }
    import asyncio as aio
    max_workers = req.concurrency if isinstance(req.concurrency, int) and req.concurrency > 0 else None
    if max_workers is None:
        try:
            import os as _os
            cpu = _os.cpu_count() or 4
            max_workers = max(4, min(12, cpu * 2))
        except Exception:
            max_workers = 6
    sem = aio.Semaphore(max_workers)
    async def wrapped(f):
        async with sem:
            return await analyze_one(f)
    results = await aio.gather(*[wrapped(f) for f in flows], return_exceptions=False)
    try:
        await db.commit()
    except Exception:
        try:
            await db.rollback()
        except Exception:
            pass
    return {"success": True, "results": results}




@router.get("/flows")
async def get_flows(
    skip: int = 0,
    limit: int = 100,
    tor_only: bool = False,
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get flows with pagination"""
    # Total count (independent of pagination)
    total_query = select(func.count(Flow.id))
    if tor_only:
        total_query = total_query.where(Flow.is_tor_predicted == True)
    total_result = await db.execute(total_query)
    total_count = total_result.scalar() or 0
    
    # Global Tor flow count (for dashboard)
    try:
        tor_count_result = await db.execute(select(func.count(Flow.id)).where(Flow.is_tor_predicted == True))
        tor_count = tor_count_result.scalar() or 0
    except Exception:
        tor_count = 0
    
    # Page query
    query = select(Flow)
    
    if tor_only:
        query = query.where(Flow.is_tor_predicted == True)
    
    query = query.offset(skip).limit(limit).order_by(Flow.start_time.desc())
    
    result = await db.execute(query)
    flows = list(result.scalars().all())
    
    payload = {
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
        # Backwards-compatible page size
        "total": len(flows),
        # Accurate total counts
        "count": total_count,
        "tor_count": tor_count
    }
    import json, hashlib
    raw = json.dumps(payload).encode("utf-8")
    etag = hashlib.md5(raw).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=payload)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.FLOWS_CACHE_TTL}, stale-while-revalidate={settings.FLOWS_CACHE_TTL * 2}"
    try:
        last_mod_dt = None
        for f in flows:
            if f.start_time and (last_mod_dt is None or f.start_time > last_mod_dt):
                last_mod_dt = f.start_time
        if last_mod_dt:
            resp.headers["Last-Modified"] = last_mod_dt.isoformat()
    except Exception:
        pass
    return resp


@router.delete("/flows/clear-all")
async def clear_all_flows(
    db: AsyncSession = Depends(get_db)
):
    """Delete all flows from the database"""
    try:
        count_result = await db.execute(select(func.count(Flow.id)))
        total_count = count_result.scalar() or 0
        
        # Delete dependent analysis results and guard estimates first to satisfy FK constraints
        await db.execute(delete(AnalysisResult))
        await db.execute(delete(GuardEstimate))
        await db.execute(delete(Flow))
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
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get Tor relays"""
    from database.connection import redis_client
    import hashlib
    cache_key = f"tor:relays:list:{skip}:{limit}:{is_exit}:{is_guard}"
    if redis_client:
        try:
            cached = await redis_client.get(cache_key)
            if cached:
                import json
                data = json.loads(cached)
                # Compute ETag from cached payload
                etag = hashlib.md5(cached).hexdigest()
                inm = request.headers.get("if-none-match") if request else None
                if inm and inm == etag:
                    return Response(status_code=304)
                resp = JSONResponse(content=data)
                resp.headers["ETag"] = etag
                resp.headers["Cache-Control"] = "public, max-age=300, stale-while-revalidate=120"
                # Use last_seen max as Last-Modified if available
                try:
                    last_mod = None
                    rels = data.get("relays", [])
                    for r in rels:
                        ts = r.get("last_seen")
                        if ts and (last_mod is None or ts > last_mod):
                            last_mod = ts
                    if last_mod:
                        resp.headers["Last-Modified"] = last_mod
                except Exception:
                    pass
                return resp
        except Exception:
            pass
    query = select(Relay)
    
    if is_exit is not None:
        query = query.where(Relay.is_exit == is_exit)
    if is_guard is not None:
        query = query.where(Relay.is_guard == is_guard)
    
    query = query.offset(skip).limit(limit)
    
    try:
        result = await db.execute(query)
        relays = list(result.scalars().all())
    except Exception as e:
        # Graceful fallback if DB connection fails: return empty set with a helpful message
        response = {
            "relays": [],
            "total": 0,
            "message": "Relays unavailable (database connection). Try Dashboard → Refresh Tor Data, then retry."
        }
        import json, hashlib
        payload = json.dumps(response).encode("utf-8")
        etag = hashlib.md5(payload).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        resp = JSONResponse(content=response)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = f"public, max-age={settings.RELAY_CACHE_TTL}, stale-while-revalidate={max(120, settings.RELAY_CACHE_TTL // 3)}"
        return resp
    
    response = {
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
    if redis_client:
        try:
            import json
            await redis_client.setex(cache_key, settings.RELAY_CACHE_TTL, json.dumps(response))
        except Exception:
            pass
    # Add HTTP caching headers
    import json, hashlib
    payload = json.dumps(response).encode("utf-8")
    etag = hashlib.md5(payload).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=response)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.RELAY_CACHE_TTL}, stale-while-revalidate={max(120, settings.RELAY_CACHE_TTL // 3)}"
    try:
        last_mod_dt = None
        for r in relays:
            if r.last_seen and (last_mod_dt is None or r.last_seen > last_mod_dt):
                last_mod_dt = r.last_seen
        if last_mod_dt:
            resp.headers["Last-Modified"] = last_mod_dt.isoformat()
    except Exception:
        pass
    return resp


@router.get("/relays/map")
async def get_relay_map(
    max_nodes: int = 300,
    type: Optional[str] = None,
    q: Optional[str] = None,
    country: Optional[str] = None,
    tier: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get Tor network map for visualization - supports params and uses cached data when available"""
    from database.connection import redis_client
    import hashlib, json
    
    # Build cache key with params
    cache_key = "tor:relay_map"
    if type or q or country or tier or max_nodes:
        cache_key = f"tor:relay_map:{type or 'all'}:{max_nodes}:{(country or (q or '').strip()[:24] or '')}:{tier or ''}"
    
    if redis_client:
        try:
            cached = await redis_client.get(cache_key)
            if cached:
                cached_data = json.loads(cached)
                # Only return cached data if it has nodes
                if cached_data.get("nodes") and len(cached_data["nodes"]) > 0:
                    print(f"Returning cached relay map data for key {cache_key}")
                    # HTTP caching headers from last refresh time
                    last_refresh = await redis_client.get("tor:relays:last_refresh")
                    etag_source = (last_refresh or "") + cache_key
                    etag = hashlib.md5(etag_source.encode("utf-8")).hexdigest()
                    inm = request.headers.get("if-none-match") if request else None
                    ims = request.headers.get("if-modified-since") if request else None
                    if inm and inm == etag:
                        return Response(status_code=304)
                    if ims and last_refresh and ims >= last_refresh:
                        return Response(status_code=304)
                    resp = JSONResponse(content=cached_data)
                    resp.headers["ETag"] = etag
                    resp.headers["Cache-Control"] = "public, max-age=1800, stale-while-revalidate=600"
                    if last_refresh:
                        resp.headers["Last-Modified"] = last_refresh
                    return resp
        except Exception as e:
            print(f"Error reading cached relay map: {e}")
            pass
    
    # Try to get valid relays first, fall back to all relays if none are marked valid
    base_query = select(Relay)
    if type == "exit":
        base_query = base_query.where(Relay.is_exit == True)
    elif type == "guard":
        base_query = base_query.where(Relay.is_guard == True)
    if country:
        base_query = base_query.where(Relay.country == country.upper())
    # Prefer valid relays
    query_valid = base_query.where(Relay.is_valid == True)
    result = await db.execute(query_valid)
    relays = list(result.scalars().all())
    
    # If no valid relays found, try getting all relays (might be a flag issue)
    if not relays:
        result_all = await db.execute(base_query)
        relays = list(result_all.scalars().all())
    
    # Optional search filter
    if q:
        ql = q.lower().strip()
        relays = [r for r in relays if (r.nickname and ql in r.nickname.lower()) or (r.ip_address and ql in r.ip_address.lower()) or (ql in r.id.lower())]
    
    # Apply bandwidth tier filter
    if tier:
        try:
            relays.sort(key=lambda r: (r.bandwidth or 0), reverse=True)
            if tier.startswith("top"):
                try:
                    n = int(tier.replace("top", ""))
                except Exception:
                    n = max_nodes
                relays = relays[:max(1, min(n, len(relays)))]
        except Exception:
            pass
    # Limit max nodes by bandwidth if present
    if isinstance(max_nodes, int) and max_nodes > 0 and len(relays) > max_nodes:
        try:
            relays.sort(key=lambda r: (r.bandwidth or 0), reverse=True)
        except Exception:
            pass
        relays = relays[:max_nodes]
    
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
            await redis_client.setex(cache_key, settings.MAP_CACHE_TTL, json.dumps(map_data))
            print(f"Cached relay map with {len(relays)} relays for {settings.MAP_CACHE_TTL} seconds under key {cache_key}")
        except Exception as e:
            print(f"Error caching relay map: {e}")
            pass
    
    # Add HTTP caching headers
    last_refresh = None
    if redis_client:
        try:
            last_refresh = await redis_client.get("tor:relays:last_refresh")
        except Exception:
            pass
    etag_source = (last_refresh or "") + cache_key
    etag = hashlib.md5(etag_source.encode("utf-8")).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    ims = request.headers.get("if-modified-since") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    if ims and last_refresh and ims >= last_refresh:
        return Response(status_code=304)
    resp = JSONResponse(content=map_data)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.MAP_CACHE_TTL}, stale-while-revalidate={max(300, settings.MAP_CACHE_TTL // 3)}"
    if last_refresh:
        resp.headers["Last-Modified"] = last_refresh
    return resp


@router.get("/analysis-results")
async def get_analysis_results(
    flow_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get analysis results"""
    query = select(AnalysisResult)
    
    if flow_id:
        query = query.where(AnalysisResult.flow_id == flow_id)
    
    query = query.offset(skip).limit(limit).order_by(AnalysisResult.analysis_timestamp.desc())
    
    result = await db.execute(query)
    results = list(result.scalars().all())
    
    payload = {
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
    import json, hashlib
    raw = json.dumps(payload).encode("utf-8")
    etag = hashlib.md5(raw).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=payload)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.ANALYSIS_CACHE_TTL}, stale-while-revalidate={settings.ANALYSIS_CACHE_TTL}"
    try:
        last_mod_dt = None
        for r in results:
            if r.analysis_timestamp and (last_mod_dt is None or r.analysis_timestamp > last_mod_dt):
                last_mod_dt = r.analysis_timestamp
        if last_mod_dt:
            resp.headers["Last-Modified"] = last_mod_dt.isoformat()
    except Exception:
        pass
    return resp


@router.get("/guard-estimates")
async def get_guard_estimates(
    limit: int = 10,
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get top guard estimates"""
    top_guards = await guard_estimator.get_top_guards(db, limit)
    
    payload = {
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
    import json, hashlib
    raw = json.dumps(payload).encode("utf-8")
    etag = hashlib.md5(raw).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=payload)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.GUARDS_CACHE_TTL}, stale-while-revalidate={settings.GUARDS_CACHE_TTL}"
    try:
        from sqlalchemy import select, func
        result = await db.execute(select(func.max(GuardEstimate.last_updated)))
        last_mod_dt = result.scalar()
        if last_mod_dt:
            resp.headers["Last-Modified"] = last_mod_dt.isoformat()
    except Exception:
        pass
    return resp


@router.get("/exit-estimates")
async def get_exit_estimates(
    limit: int = 10,
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Get top exit estimates aggregated from analysis results"""
    from sqlalchemy import select, func
    rows_result = await db.execute(
        select(
            AnalysisResult.exit_fingerprint,
            func.count(AnalysisResult.id),
            func.avg(func.coalesce(AnalysisResult.exit_match_score, AnalysisResult.path_confidence)),
            func.avg(AnalysisResult.exit_match_score),
            func.avg(AnalysisResult.path_confidence),
            func.max(AnalysisResult.analysis_timestamp)
        ).where(AnalysisResult.exit_fingerprint.isnot(None))
        .group_by(AnalysisResult.exit_fingerprint)
    )
    rows = rows_result.all()
    entries = []
    for efp, cnt, avg_combined, avg_exit, avg_path, last_ts in rows:
        score = float(avg_combined or 0.0)
        relay_result = await db.execute(select(Relay).where(Relay.id == efp))
        relay = relay_result.scalar_one_or_none()
        if relay:
            entries.append({
                "fingerprint": relay.id,
                "nickname": relay.nickname,
                "ip_address": relay.ip_address,
                "score": score,
                "avg_exit_match": float(avg_exit or 0.0),
                "avg_path_confidence": float(avg_path or 0.0),
                "supporting_flows": int(cnt or 0),
                "last_updated": last_ts.isoformat() if last_ts else None
            })
    entries.sort(key=lambda e: e["score"], reverse=True)
    payload = {
        "exits": entries[:limit]
    }
    import json, hashlib
    raw = json.dumps(payload).encode("utf-8")
    etag = hashlib.md5(raw).hexdigest()
    inm = request.headers.get("if-none-match") if request else None
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=payload)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.EXITS_CACHE_TTL}, stale-while-revalidate={settings.EXITS_CACHE_TTL}"
    try:
        last_mod_dt = None
        for e in entries:
            if e["last_updated"]:
                from datetime import datetime
                try:
                    dt = datetime.fromisoformat(e["last_updated"])
                    if last_mod_dt is None or dt > last_mod_dt:
                        last_mod_dt = dt
                except Exception:
                    pass
        if last_mod_dt:
            resp.headers["Last-Modified"] = last_mod_dt.isoformat()
    except Exception:
        pass
    return resp

@router.get("/relay-countries")
async def get_relay_countries(
    db: AsyncSession = Depends(get_db),
    request: Request = None
):
    """Return distinct relay countries with counts"""
    try:
        from sqlalchemy import select, func
        result = await db.execute(
            select(Relay.country, func.count(Relay.id))
            .where(Relay.country.isnot(None))
            .group_by(Relay.country)
            .order_by(func.count(Relay.id).desc())
        )
        rows = result.all()
        payload = {
            "countries": [{"code": (c or "Unknown"), "count": int(cnt)} for c, cnt in rows],
            "total": len(rows)
        }
        import json, hashlib
        raw = json.dumps(payload).encode("utf-8")
        etag = hashlib.md5(raw).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        resp = JSONResponse(content=payload)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=600, stale-while-revalidate=600"
        from datetime import datetime
        resp.headers["Last-Modified"] = datetime.utcnow().isoformat()
        return resp
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting relay countries: {str(e)}")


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
    
    payload = {
        "flow_id": flow_id,
        "path": {
            "guard": relays.get(analysis.guard_fingerprint) if analysis.guard_fingerprint else None,
            "middle": relays.get(analysis.middle_fingerprint) if analysis.middle_fingerprint else None,
            "exit": relays.get(analysis.exit_fingerprint) if analysis.exit_fingerprint else None
        },
        "confidence": analysis.path_confidence,
        "reasoning": reasoning
    }
    import json, hashlib
    raw = json.dumps(payload).encode("utf-8")
    etag = hashlib.md5(raw).hexdigest()
    inm = None
    try:
        inm = request.headers.get("if-none-match") if request else None
    except Exception:
        pass
    if inm and inm == etag:
        return Response(status_code=304)
    resp = JSONResponse(content=payload)
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = f"public, max-age={settings.ANALYSIS_CACHE_TTL}, stale-while-revalidate={settings.ANALYSIS_CACHE_TTL}"
    try:
        if analysis.analysis_timestamp:
            resp.headers["Last-Modified"] = analysis.analysis_timestamp.isoformat()
    except Exception:
        pass
    return resp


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
        # Mark mode as manual to show overlay
        from database.connection import get_redis
        redis = await get_redis()
        if redis:
            try:
                await redis.set("tor:refresh:mode", "manual")
            except Exception:
                pass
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
        
        if redis:
            try:
                await redis.delete("tor:refresh:mode")
            except Exception:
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


class LiveCaptureRequest(BaseModel):
    interface: Optional[str] = None
    duration: int = 60
    filter_str: Optional[str] = None

@router.post("/start-live-capture")
async def start_live_capture(req: LiveCaptureRequest):
    """Start live Tor traffic capture"""
    try:
        live_capture = get_live_capture()
        
        if live_capture.capturing:
            return {
                "error": "Capture already in progress",
                "status": live_capture.get_status()
            }
        
        output_path = live_capture.start_capture(
            interface=req.interface,
            duration=req.duration,
            filter_str=req.filter_str
        )
        
        return {
            "success": True,
            "message": "Live capture started",
            "output_path": output_path,
            "duration": req.duration,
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
            try:
                # Store PCAP path for side-channel usage
                from database.pcap_storage import store_pcap_path
                store_pcap_path("live_capture_latest", output_path, expires_in_hours=24)
            except Exception:
                pass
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
async def get_network_interfaces(request: Request = None):
    """Get list of available network interfaces"""
    try:
        live_capture = get_live_capture()
        interfaces = live_capture.get_available_interfaces()
        
        from utils.tor_detector import check_tor_running, check_tor_installed, check_tor_browser_running, get_tor_socks_port
        
        tor_running, tor_message = check_tor_running()
        tor_browser_running = check_tor_browser_running()
        tor_port = get_tor_socks_port()
        tor_installed, install_msg = check_tor_installed()
        payload = {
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
        import json, hashlib
        raw = json.dumps(payload).encode("utf-8")
        etag = hashlib.md5(raw).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        resp = JSONResponse(content=payload)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=30, stale-while-revalidate=60"
        from datetime import datetime
        resp.headers["Last-Modified"] = datetime.utcnow().isoformat()
        return resp
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting interfaces: {str(e)}")


@router.get("/tor-status")
async def get_tor_status(request: Request = None):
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
        
        payload = {
            "tor_running": tor_running,
            "tor_message": tor_message,
            "tor_browser_running": tor_browser_running,
            "tor_socks_port": tor_port,
            "tor_installed": tor_installed,
            "install_message": install_msg,
            "recommendation": recommendation
        }
        import json, hashlib
        raw = json.dumps(payload).encode("utf-8")
        etag = hashlib.md5(raw).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        from datetime import datetime
        resp = JSONResponse(content=payload)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=30, stale-while-revalidate=60"
        resp.headers["Last-Modified"] = datetime.utcnow().isoformat()
        return resp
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

@router.get("/system/status")
async def get_system_status(request: Request = None):
    try:
        redis = await get_redis()
        tor_refresh = {}
        pcap = {}
        if redis:
            try:
                rs = await redis.get("tor:refresh:status")
                rp = await redis.get("tor:refresh:progress")
                rm = await redis.get("tor:refresh:mode")
                if rs:
                    tor_refresh["status"] = rs
                if rp:
                    import json
                    try:
                        tor_refresh["progress"] = json.loads(rp)
                    except Exception:
                        tor_refresh["progress"] = {"raw": rp}
                if rm:
                    tor_refresh["mode"] = rm
            except Exception:
                pass
            try:
                pp = await redis.get("pcap:processing")
                if pp:
                    import json
                    try:
                        pcap = json.loads(pp)
                    except Exception:
                        pcap = {"raw": pp}
            except Exception:
                pass
        # Prefer in-memory fallback when Redis is absent or empty
        if (not pcap or (isinstance(pcap, dict) and not pcap.get("status"))) and _system_state.get("pcap"):
            pcap = _system_state["pcap"]
        payload = {
            "tor_refresh": tor_refresh,
            "pcap": pcap,
            "server_time": datetime.utcnow().isoformat()
        }
        import json, hashlib
        raw = json.dumps(payload).encode("utf-8")
        etag = hashlib.md5(raw).hexdigest()
        inm = request.headers.get("if-none-match") if request else None
        if inm and inm == etag:
            return Response(status_code=304)
        resp = JSONResponse(content=payload)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = "public, max-age=5, stale-while-revalidate=10"
        return resp
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error getting system status: {str(e)}")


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
    from services.tor_collector import TorCollector
    await websocket.accept()
    
    try:
        while True:
            # Send periodic updates
            import asyncio
            await asyncio.sleep(10)
            
            # Get latest stats
            async with AsyncSessionLocal() as db:
                flow_count = None
                tor_flow_count = None
                redis = await get_redis()
                refresh_status = None
                refresh_progress = None
                if redis:
                    try:
                        # Try cached counts first (set elsewhere or by us below)
                        fc_raw = await redis.get("stats:flow_count")
                        tfc_raw = await redis.get("stats:tor_flow_count")
                        if fc_raw is not None:
                            flow_count = int(fc_raw)
                        if tfc_raw is not None:
                            tor_flow_count = int(tfc_raw)
                    except Exception:
                        pass
                if flow_count is None or tor_flow_count is None:
                    # Compute counts and cache briefly to reduce DB load from frequent WS updates
                    try:
                        fc_res = await db.execute(select(func.count(Flow.id)))
                        flow_count = fc_res.scalar() or 0
                        tfc_res = await db.execute(select(func.count(Flow.id)).where(Flow.is_tor_predicted == True))
                        tor_flow_count = tfc_res.scalar() or 0
                        if redis:
                            try:
                                await redis.setex("stats:flow_count", 30, str(flow_count))
                                await redis.setex("stats:tor_flow_count", 30, str(tor_flow_count))
                            except Exception:
                                pass
                    except Exception:
                        flow_count = 0
                        tor_flow_count = 0
                
                if redis:
                    try:
                        refresh_status = await redis.get("tor:refresh:status")
                        refresh_progress = await redis.get("tor:refresh:progress")
                        refresh_mode = await redis.get("tor:refresh:mode")
                    except Exception:
                        pass
                else:
                    # Fallback: in-memory refresh state (when Redis is unavailable)
                    try:
                        state = TorCollector.get_refresh_state()
                        refresh_status = state.get("status")
                        refresh_progress = state.get("progress")
                        refresh_mode = None
                    except Exception:
                        refresh_status = None
                        refresh_progress = None
                        refresh_mode = None
                payload = {
                    "type": "stats",
                    "total_flows": flow_count,
                    "tor_flows": tor_flow_count,
                    "timestamp": datetime.now().isoformat()
                }
                if refresh_status:
                    payload["refresh_status"] = refresh_status
                if refresh_progress:
                    if isinstance(refresh_progress, (str, bytes)):
                        try:
                            import json
                            payload["refresh_progress"] = json.loads(refresh_progress)
                        except Exception:
                            payload["refresh_progress"] = {"raw": refresh_progress}
                    else:
                        payload["refresh_progress"] = refresh_progress
                if refresh_mode:
                    payload["refresh_mode"] = refresh_mode if isinstance(refresh_mode, str) else str(refresh_mode)
                await websocket.send_json(payload)
    
    except WebSocketDisconnect:
        pass

