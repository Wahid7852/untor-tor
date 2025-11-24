"""
PCAP file path storage for side-channel analysis
Stores PCAP file paths temporarily to enable side-channel analysis
"""
from typing import Optional, Dict
import os
from datetime import datetime, timedelta
from pathlib import Path
from config.settings import settings

# In-memory storage for PCAP paths (keyed by file_id)
# In production, this could be stored in Redis or database
_pcap_paths: Dict[str, Dict] = {}


def store_pcap_path(file_id: str, pcap_path: str, expires_in_hours: int = 24):
    """Store PCAP file path for later retrieval"""
    expires_at = datetime.now() + timedelta(hours=expires_in_hours)
    _pcap_paths[file_id] = {
        'path': pcap_path,
        'expires_at': expires_at,
        'created_at': datetime.now()
    }


def get_pcap_path(file_id: str) -> Optional[str]:
    """Get PCAP file path if it exists and hasn't expired"""
    if file_id not in _pcap_paths:
        return None
    
    entry = _pcap_paths[file_id]
    
    # Check if expired
    if datetime.now() > entry['expires_at']:
        # Clean up expired entry
        del _pcap_paths[file_id]
        return None
    
    # Check if file still exists
    if os.path.exists(entry['path']):
        return entry['path']
    else:
        # File doesn't exist, remove entry
        del _pcap_paths[file_id]
        return None


def cleanup_expired_paths():
    """Remove expired PCAP path entries"""
    now = datetime.now()
    expired_keys = [
        key for key, entry in _pcap_paths.items()
        if now > entry['expires_at']
    ]
    for key in expired_keys:
        del _pcap_paths[key]
    return len(expired_keys)


def get_pcap_path_by_flow_id(flow_id: str) -> Optional[str]:
    """Get PCAP path by flow ID (requires database lookup)"""
    # This would require storing file_id in Flow model or session
    # For now, we'll search through stored paths
    # In production, store file_id -> pcap_path mapping in database
    cleanup_expired_paths()
    
    # Try to find by checking if any stored PCAP contains flows from this session
    # This is a simplified approach - in production, use proper session/file_id tracking
    for entry in _pcap_paths.values():
        if os.path.exists(entry['path']):
            return entry['path']
    
    return None

