"""
Digital signature service for report integrity
"""
import hashlib
from datetime import datetime
from typing import Dict
import json


class DigitalSignature:
    """Service for creating and verifying digital signatures"""
    
    @staticmethod
    def create_signature(data: Dict) -> Dict:
        """Create SHA-256 signature for data"""
        # Convert data to JSON string
        json_str = json.dumps(data, sort_keys=True, default=str)
        
        # Create hash
        hash_obj = hashlib.sha256(json_str.encode())
        signature = hash_obj.hexdigest()
        
        return {
            "signature": signature,
            "algorithm": "SHA-256",
            "timestamp": datetime.utcnow().isoformat(),
            "data_hash": hash_obj.hexdigest()
        }
    
    @staticmethod
    def verify_signature(data: Dict, signature: str) -> bool:
        """Verify data signature"""
        # Recreate signature
        json_str = json.dumps(data, sort_keys=True, default=str)
        hash_obj = hashlib.sha256(json_str.encode())
        computed_signature = hash_obj.hexdigest()
        
        return computed_signature == signature
    
    @staticmethod
    def hash_file(file_path: str) -> str:
        """Create SHA-256 hash of file"""
        hash_obj = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_obj.update(chunk)
        return hash_obj.hexdigest()

