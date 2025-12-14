from typing import Optional, Dict
import os
from datetime import datetime, timedelta
_pcap_paths: Dict[str, Dict] = {}

def store_pcap_path(file_id: str, pcap_path: str, expires_in_hours: int=24):
    expires_at = datetime.now() + timedelta(hours=expires_in_hours)
    _pcap_paths[file_id] = {'path': pcap_path, 'expires_at': expires_at, 'created_at': datetime.now()}

def get_pcap_path(file_id: str) -> Optional[str]:
    if file_id not in _pcap_paths:
        return None
    entry = _pcap_paths[file_id]
    if datetime.now() > entry['expires_at']:
        del _pcap_paths[file_id]
        return None
    if os.path.exists(entry['path']):
        return entry['path']
    else:
        del _pcap_paths[file_id]
        return None

def cleanup_expired_paths():
    now = datetime.now()
    expired_keys = [key for key, entry in _pcap_paths.items() if now > entry['expires_at']]
    for key in expired_keys:
        del _pcap_paths[key]
    return len(expired_keys)

def get_pcap_path_by_flow_id(flow_id: str) -> Optional[str]:
    cleanup_expired_paths()
    for entry in _pcap_paths.values():
        if os.path.exists(entry['path']):
            return entry['path']
    return None
