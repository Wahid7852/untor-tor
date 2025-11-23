"""
Tor network data collector
Fetches consensus, Onionoo data, and relay descriptors
"""
import aiohttp
import asyncio
from datetime import datetime, timezone
from typing import List, Dict, Optional
import json
from config.settings import settings
from database.models import Relay
from sqlalchemy.ext.asyncio import AsyncSession
from database.connection import AsyncSessionLocal, get_redis


class TorCollector:
    """Collects and updates Tor network data"""
    
    def __init__(self):
        self.consensus_url = settings.TOR_CONSENSUS_URL
        self.onionoo_url = settings.ONIONOO_URL
    
    async def collect_all(self):
        """Collect all Tor data"""
        print("Starting Tor data collection...")
        
        # Collect from Onionoo (easier API)
        await self.collect_onionoo()
        
        # Optionally collect consensus (more complex parsing)
        # await self.collect_consensus()
        
        print("Tor data collection complete")
    
    async def collect_onionoo(self):
        """Collect relay data from Onionoo API"""
        async with aiohttp.ClientSession() as session:
            # Get summary
            async with session.get(f"{self.onionoo_url}/summary") as response:
                if response.status == 200:
                    data = await response.json()
                    relays = data.get("relays", [])
                    print(f"Fetched {len(relays)} relays from Onionoo")
                    
                    # Process and store relays
                    async with AsyncSessionLocal() as db:
                        await self._store_relays(db, relays)
                        await db.commit()
    
    async def _store_relays(self, db: AsyncSession, relays: List[Dict]):
        """Store relay data in database"""
        for relay_data in relays:
            fingerprint = relay_data.get("fingerprint", "")
            if not fingerprint:
                continue
            
            # Check if exists
            from sqlalchemy import select
            result = await db.execute(
                select(Relay).where(Relay.id == fingerprint)
            )
            existing = result.scalar_one_or_none()
            
            # Parse flags
            flags = relay_data.get("flags", [])
            
            # Parse dates
            first_seen = None
            last_seen = None
            if relay_data.get("first_seen"):
                first_seen = datetime.fromisoformat(relay_data["first_seen"].replace("Z", "+00:00"))
            if relay_data.get("last_seen"):
                last_seen = datetime.fromisoformat(relay_data["last_seen"].replace("Z", "+00:00"))
            
            relay_dict = {
                "id": fingerprint,
                "nickname": relay_data.get("nickname", ""),
                "ip_address": relay_data.get("a", [""])[0] if relay_data.get("a") else "",
                "port": relay_data.get("orport", 0),
                "is_guard": "Guard" in flags,
                "is_exit": "Exit" in flags,
                "is_middle": "Running" in flags and "Guard" not in flags and "Exit" not in flags,
                "is_stable": "Stable" in flags,
                "is_fast": "Fast" in flags,
                "is_valid": "Valid" in flags,
                "bandwidth": relay_data.get("observed_bandwidth", 0),
                "uptime": relay_data.get("uptime", 0),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "asn": relay_data.get("as", None),
                "as_name": relay_data.get("as_name", None),
                "country": relay_data.get("country", ""),
                "family": json.dumps(relay_data.get("family", [])),
                "consensus_weight": relay_data.get("consensus_weight", 0),
                "consensus_data": json.dumps(relay_data)
            }
            
            if existing:
                # Update
                for key, value in relay_dict.items():
                    setattr(existing, key, value)
            else:
                # Create
                relay = Relay(**relay_dict)
                db.add(relay)
        
        print(f"Stored {len(relays)} relays in database")
    
    async def get_active_exits(self, start_time: datetime, end_time: datetime) -> List[Relay]:
        """Get exit relays active during time window"""
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select, and_
            
            result = await db.execute(
                select(Relay).where(
                    and_(
                        Relay.is_exit == True,
                        Relay.is_valid == True,
                        Relay.last_seen >= start_time,
                        Relay.first_seen <= end_time
                    )
                )
            )
            return list(result.scalars().all())
    
    async def get_guards(self) -> List[Relay]:
        """Get all guard relays"""
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            
            result = await db.execute(
                select(Relay).where(
                    Relay.is_guard == True,
                    Relay.is_valid == True
                )
            )
            return list(result.scalars().all())
    
    async def cache_consensus(self):
        """Cache consensus data in Redis"""
        from database.connection import redis_client
        if redis_client is None:
            return  # Redis not available, skip caching
        redis = redis_client
        async with AsyncSessionLocal() as db:
            from sqlalchemy import select
            
            result = await db.execute(select(Relay))
            relays = result.scalars().all()
            
            consensus_data = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "relays": [
                    {
                        "fingerprint": r.id,
                        "ip": r.ip_address,
                        "is_exit": r.is_exit,
                        "is_guard": r.is_guard,
                        "bandwidth": r.bandwidth,
                        "last_seen": r.last_seen.isoformat() if r.last_seen else None
                    }
                    for r in relays
                ]
            }
            
            await redis.setex(
                "tor:consensus",
                settings.CONSENSUS_CACHE_TTL,
                json.dumps(consensus_data)
            )
            print("Cached consensus data in Redis")

