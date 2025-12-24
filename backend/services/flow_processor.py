from services.pcap_processor import PCAPProcessor
from database.models import Flow
from database.connection import AsyncSessionLocal
from typing import List
import asyncio
from config.settings import settings

class FlowProcessor:

    def __init__(self):
        self.pcap_processor = PCAPProcessor(
            geoip_asn_db_path=getattr(settings, 'GEOIP_ASN_DB_PATH', '') or None,
            geoip_city_db_path=getattr(settings, 'GEOIP_CITY_DB_PATH', '') or None
        )

    async def process_pcap(self, pcap_path: str, db_session=None) -> List[str]:
        flows = await asyncio.to_thread(self.pcap_processor.extract_flows, pcap_path)
        flow_ids = []
        if db_session:
            db = db_session
            try:
                for flow_features in flows:
                    flow = Flow(src_ip=flow_features.src_ip, dst_ip=flow_features.dst_ip, src_port=flow_features.src_port, dst_port=flow_features.dst_port, protocol=flow_features.protocol, start_time=flow_features.start_time, end_time=flow_features.end_time, duration=flow_features.duration, packet_count=flow_features.packet_count, byte_count=flow_features.byte_count, iat_mean=flow_features.iat_mean, iat_std=flow_features.iat_std, iat_min=flow_features.iat_min, iat_max=flow_features.iat_max, burst_count=flow_features.burst_count, burst_duration=flow_features.burst_duration, throughput_mean=flow_features.throughput_mean, throughput_peak=flow_features.throughput_peak, tcp_timestamp_mean=flow_features.tcp_timestamp_mean, tcp_timestamp_std=flow_features.tcp_timestamp_std, entropy_score=flow_features.entropy_score, arp_mac=flow_features.arp_mac, asn=flow_features.asn, as_name=flow_features.as_name)
                    db.add(flow)
                    await db.flush()
                    flow_ids.append(flow.id)
            except Exception:
                await db.rollback()
                raise
        else:
            if AsyncSessionLocal is None:
                raise RuntimeError('Database not initialized. Call init_db() first.')
            async with AsyncSessionLocal() as db:
                try:
                    for flow_features in flows:
                        flow = Flow(src_ip=flow_features.src_ip, dst_ip=flow_features.dst_ip, src_port=flow_features.src_port, dst_port=flow_features.dst_port, protocol=flow_features.protocol, start_time=flow_features.start_time, end_time=flow_features.end_time, duration=flow_features.duration, packet_count=flow_features.packet_count, byte_count=flow_features.byte_count, iat_mean=flow_features.iat_mean, iat_std=flow_features.iat_std, iat_min=flow_features.iat_min, iat_max=flow_features.iat_max, burst_count=flow_features.burst_count, burst_duration=flow_features.burst_duration, throughput_mean=flow_features.throughput_mean, throughput_peak=flow_features.throughput_peak, tcp_timestamp_mean=flow_features.tcp_timestamp_mean, tcp_timestamp_std=flow_features.tcp_timestamp_std, entropy_score=flow_features.entropy_score, arp_mac=flow_features.arp_mac, asn=flow_features.asn, as_name=flow_features.as_name)
                        db.add(flow)
                        await db.flush()
                        flow_ids.append(flow.id)
                    await db.commit()
                except Exception:
                    await db.rollback()
                    raise
        return flow_ids
