import aiohttp
import asyncio
from datetime import datetime, timezone
from typing import List, Dict, Optional
import json
from config.settings import settings
from database.models import Relay
from sqlalchemy.ext.asyncio import AsyncSession
import database.connection as dbconn


class TorCollector:
    """Collects and updates Tor network data with caching support"""
    
    CACHE_KEY_LAST_REFRESH = "tor:relays:last_refresh"
    CACHE_KEY_RELAY_COUNT = "tor:relays:count"
    CACHE_KEY_RELAY_IPS = "tor:relays:ip_addresses"
    ONIONOO_ETAG_KEY = "tor:onionoo:etag"
    ONIONOO_LAST_MODIFIED_KEY = "tor:onionoo:last_modified"
    
    def __init__(self):
        self.consensus_url = settings.TOR_CONSENSUS_URL
        self.onionoo_url = settings.ONIONOO_URL
        # Prevent concurrent refreshes that can deadlock the DB or Redis
        self.refresh_lock = asyncio.Lock()
        # In-memory fallback for progress if Redis is not available
        global _refresh_state
        if '_refresh_state' not in globals():
            _refresh_state = {"status": None, "progress": None}
    
    @staticmethod
    def set_refresh_status(status: str):
        global _refresh_state
        _refresh_state["status"] = status
    
    @staticmethod
    def set_refresh_progress(percent: int, phase: str, message: Optional[str] = None):
        global _refresh_state
        _refresh_state["progress"] = {"percent": percent, "phase": phase}
        if message:
            _refresh_state["progress"]["message"] = message
    
    @staticmethod
    def get_refresh_state():
        global _refresh_state
        return _refresh_state or {"status": None, "progress": None}
    
    async def _get_redis(self):
        return await dbconn.get_redis()
    
    async def is_refresh_needed(self, force: bool = False) -> bool:
        """Check if relay data refresh is needed based on cache"""
        if force:
            return True
        
        redis = await self._get_redis()
        if not redis:
            async with dbconn.AsyncSessionLocal() as db:
                from sqlalchemy import select, func
                result = await db.execute(select(func.count(Relay.id)).where(Relay.is_valid == True))
                count = result.scalar() or 0
                return count == 0
        
        last_refresh_str = await redis.get(self.CACHE_KEY_LAST_REFRESH)
        if not last_refresh_str:
            return True
        
        try:
            last_refresh = datetime.fromisoformat(last_refresh_str)
            refresh_interval = settings.TOR_REFRESH_INTERVAL
            age_seconds = (datetime.now(timezone.utc) - last_refresh.replace(tzinfo=timezone.utc)).total_seconds()
            return age_seconds > refresh_interval
        except (ValueError, AttributeError):
            return True
    
    async def _update_cache(self, relay_count: int, relay_ips: set):
        """Update cache with refresh metadata"""
        redis = await self._get_redis()
        if not redis:
            return
        
        try:
            now = datetime.now(timezone.utc).isoformat()
            await redis.setex(
                self.CACHE_KEY_LAST_REFRESH,
                settings.RELAY_CACHE_TTL * 2,
                now
            )
            await redis.setex(
                self.CACHE_KEY_RELAY_COUNT,
                settings.RELAY_CACHE_TTL * 2,
                str(relay_count)
            )
            ip_list = list(relay_ips)[:10000]
            await redis.setex(
                self.CACHE_KEY_RELAY_IPS,
                settings.RELAY_CACHE_TTL * 2,
                json.dumps(ip_list)
            )
        except Exception as e:
            print(f"Warning: Failed to update cache: {e}")
    
    async def collect_all(self, force: bool = False):
        """Collect all Tor data (only if refresh is needed or forced)"""
        # Only one refresh at a time
        if self.refresh_lock.locked():
            print("Refresh already in progress, skipping duplicate request.")
            return
        
        async with self.refresh_lock:
            if not await self.is_refresh_needed(force=force):
                print("Relay data is fresh, skipping refresh. Use force=True to refresh anyway.")
                return
            
            print("Starting Tor data collection...")
            redis = await self._get_redis()
            if redis:
                try:
                    await redis.set("tor:refresh:status", "running")
                    await redis.set("tor:refresh:progress", json.dumps({"percent": 0, "phase": "fetch"}))
                except Exception:
                    pass
            else:
                TorCollector.set_refresh_status("running")
                TorCollector.set_refresh_progress(0, "fetch")
            try:
                # Guard against long hangs: hard timeout for the whole fetch/store cycle
                relay_count = await asyncio.wait_for(self.collect_onionoo(), timeout=600)
            except asyncio.TimeoutError:
                print("ERROR: Tor data collection timed out (5 minutes).")
                if redis:
                    try:
                        await redis.set("tor:refresh:status", "error")
                        await redis.set("tor:refresh:progress", json.dumps({"percent": 0, "phase": "error", "message": "Timed out fetching Tor data"}))
                    except Exception:
                        pass
                else:
                    TorCollector.set_refresh_status("error")
                    TorCollector.set_refresh_progress(0, "error", "Timed out fetching Tor data")
                return
            
            if relay_count and relay_count > 0:
                async with dbconn.AsyncSessionLocal() as db:
                    from sqlalchemy import select
                    result = await db.execute(select(Relay.ip_address).where(Relay.is_valid == True))
                    relay_ips = {ip for ip, in result.all()}
                    await self._update_cache(relay_count, relay_ips)
            
            if redis:
                try:
                    await redis.set("tor:refresh:progress", json.dumps({"percent": 100, "phase": "store"}))
                    await redis.set("tor:refresh:status", "complete")
                except Exception:
                    pass
            else:
                TorCollector.set_refresh_progress(100, "store")
                TorCollector.set_refresh_status("complete")
            print("Tor data collection complete")
    
    async def collect_onionoo(self) -> int:
        """Collect relay data from Onionoo API - uses details endpoint for flags
        
        Returns:
            Number of relays stored
        """
        try:
            # Allow generous timeout; Onionoo can be slow/large
            timeout = aiohttp.ClientTimeout(total=480, connect=60, sock_read=180)
            attempts = 2
            for attempt in range(1, attempts + 1):
                try:
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        print(f"Fetching relay data from {self.onionoo_url}/details... (attempt {attempt}/{attempts})")
                        headers = {"Accept-Encoding": "gzip, deflate"}
                        redis = await self._get_redis()
                        if redis:
                            try:
                                etag = await redis.get(self.ONIONOO_ETAG_KEY)
                                last_mod = await redis.get(self.ONIONOO_LAST_MODIFIED_KEY)
                                if etag:
                                    headers["If-None-Match"] = etag
                                if last_mod:
                                    headers["If-Modified-Since"] = last_mod
                            except Exception:
                                pass
                        async with session.get(f"{self.onionoo_url}/details?type=relay", headers=headers) as response:
                            if response.status == 200:
                                # Update progress: fetching phase
                                if redis:
                                    try:
                                        await redis.set("tor:refresh:progress", json.dumps({"percent": 10, "phase": "fetch", "message": "Downloading relay data..."}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(10, "fetch", "Downloading relay data...")
                                print("Received response, parsing JSON...")
                                data = await response.json()
                                # Update progress: parsing phase
                                if redis:
                                    try:
                                        await redis.set("tor:refresh:progress", json.dumps({"percent": 20, "phase": "fetch", "message": "Parsing relay data..."}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(20, "fetch", "Parsing relay data...")
                                if redis:
                                    try:
                                        etag_hdr = response.headers.get("ETag")
                                        last_mod_hdr = response.headers.get("Last-Modified")
                                        if etag_hdr:
                                            await redis.set(self.ONIONOO_ETAG_KEY, etag_hdr)
                                        if last_mod_hdr:
                                            await redis.set(self.ONIONOO_LAST_MODIFIED_KEY, last_mod_hdr)
                                    except Exception:
                                        pass
                                relays = data.get("relays", [])
                                print(f"Fetched {len(relays)} relays from Onionoo details endpoint")
                                
                                if not relays:
                                    print("Warning: No relays returned from Onionoo API")
                                    return 0
                                
                                # Update progress: starting storage
                                if redis:
                                    try:
                                        await redis.set("tor:refresh:progress", json.dumps({"percent": 30, "phase": "store", "message": f"Storing {len(relays)} relays in database..."}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(30, "store", f"Storing {len(relays)} relays in database...")
                                
                                print(f"Storing {len(relays)} relays in database...")
                                async with dbconn.AsyncSessionLocal() as db:
                                    try:
                                        # Timeout storage to avoid indefinite hangs on large inserts
                                        stored_count = await asyncio.wait_for(self._store_relays(db, relays), timeout=240)
                                    except asyncio.TimeoutError:
                                        print("ERROR: Storing relays timed out after 4 minutes.")
                                        if redis:
                                            try:
                                                await redis.set("tor:refresh:status", "error")
                                                await redis.set("tor:refresh:progress", json.dumps({"percent": 50, "phase": "error", "message": "Timed out storing relays"}))
                                            except Exception:
                                                pass
                                        else:
                                            TorCollector.set_refresh_status("error")
                                            TorCollector.set_refresh_progress(50, "error", "Timed out storing relays")
                                        raise
                                    try:
                                        await db.commit()
                                    except Exception as commit_error:
                                        from sqlalchemy.exc import PendingRollbackError
                                        if isinstance(commit_error, PendingRollbackError):
                                            try:
                                                await db.rollback()
                                            except:
                                                pass
                                    print(f"Successfully stored {stored_count} relays in database")
                                    return stored_count
                            elif response.status == 304:
                                async with dbconn.AsyncSessionLocal() as db:
                                    from sqlalchemy import select, func
                                    count_result = await db.execute(select(func.count(Relay.id)).where(Relay.is_valid == True))
                                    return count_result.scalar() or 0
                            else:
                                error_text = await response.text()
                                raise Exception(f"Onionoo API returned status {response.status}: {error_text}")
                except asyncio.TimeoutError:
                    print(f"Attempt {attempt} timed out while fetching Onionoo data.")
                    if attempt == attempts:
                        raise Exception("Request to Onionoo API timed out after extended wait. The API may be slow or unreachable.")
                    await asyncio.sleep(2)
                    continue
                except aiohttp.ClientError as e:
                    if attempt == attempts:
                        raise Exception(f"Network error connecting to Onionoo API: {str(e)}")
                    await asyncio.sleep(2)
                    continue
            # Should not reach here
            raise Exception("Failed to fetch Onionoo data after retries.")
        except Exception as e:
            import traceback
            error_trace = traceback.format_exc()
            print(f"ERROR in collect_onionoo: {str(e)}")
            print(f"Traceback:\n{error_trace}")
            raise Exception(f"Error collecting Onionoo data: {str(e)}. Full traceback in server logs.")
    
    async def _store_relays(self, db: AsyncSession, relays: List[Dict]) -> int:
        """Store relay data in database - optimized for batch operations using bulk upsert
        
        Returns:
            Number of relays successfully stored
        """
        from sqlalchemy import insert, update, select
        dialect_name = None
        try:
            async with dbconn.AsyncSessionLocal() as _db_detect:
                dialect_name = _db_detect.bind.dialect.name
        except Exception:
            dialect_name = None
        if dialect_name == 'postgresql':
            from sqlalchemy.dialects.postgresql import insert as pg_insert
        
        stored_count = 0
        skipped_count = 0
        guard_count = 0
        exit_count = 0
        middle_count = 0
        both_guard_exit_count = 0
        
        batch_size = 25
        total_batches = (len(relays) + batch_size - 1) // batch_size
        if settings.DEBUG:
            print(f"Processing {len(relays)} relays in {total_batches} batches of {batch_size}...")
        
        for batch_num in range(total_batches):
            start_idx = batch_num * batch_size
            end_idx = min(start_idx + batch_size, len(relays))
            batch = relays[start_idx:end_idx]
            
            if settings.DEBUG:
                print(f"Processing batch {batch_num + 1}/{total_batches} ({len(batch)} relays)...")
            
            batch_values = []
            for relay_data in batch:
                fingerprint = relay_data.get("fingerprint", relay_data.get("f", ""))
                if not fingerprint:
                    skipped_count += 1
                    continue
                
                flags = relay_data.get("flags", [])
                
                if not flags:
                    flags = []
                elif isinstance(flags, str):
                    flags = [flags]
                
                flags_lower = []
                for f in flags:
                    if isinstance(f, str):
                        flags_lower.append(f.lower())
                    else:
                        flags_lower.append(str(f).lower())
                
                is_running = relay_data.get("running", relay_data.get("r", False))
                
                first_seen = None
                last_seen = None
                if relay_data.get("first_seen"):
                    first_seen = datetime.fromisoformat(relay_data["first_seen"].replace("Z", "+00:00"))
                if relay_data.get("last_seen"):
                    last_seen = datetime.fromisoformat(relay_data["last_seen"].replace("Z", "+00:00"))
                
                ip_address = ""
                port = 0
                
                or_addresses = relay_data.get("or_addresses", relay_data.get("a", []))
                if or_addresses and len(or_addresses) > 0:
                    first_addr = or_addresses[0]
                    
                    # Handle IPv6 format: [2001:db8::1]:9001
                    if first_addr.startswith("[") and "]" in first_addr:
                        parts = first_addr.rsplit("]:", 1)
                        if len(parts) == 2:
                            ip_address = parts[0][1:]
                            try:
                                port = int(parts[1])
                            except:
                                port = 0
                        else:
                            ip_address = first_addr.strip("[]")
                    elif ":" in first_addr:
                        if first_addr.count(":") > 1 and not first_addr.startswith("["):
                            parts = first_addr.rsplit(":", 1)
                            if len(parts) == 2:
                                ip_address = parts[0]
                                try:
                                    port = int(parts[1])
                                except:
                                    port = 0
                            else:
                                ip_address = first_addr
                        else:
                            parts = first_addr.split(":")
                            if len(parts) == 2:
                                ip_address = parts[0]
                                try:
                                    port = int(parts[1])
                                except:
                                    port = 0
                            else:
                                ip_address = first_addr
                    else:
                        ip_address = first_addr
                
                if port == 0:
                    port = relay_data.get("or_port", relay_data.get("orport", 0))
                    if isinstance(port, str):
                        try:
                            port = int(port)
                        except:
                            port = 0
                
                is_guard_flag = "guard" in flags_lower
                is_exit_flag = "exit" in flags_lower
                is_running_flag = "running" in flags_lower
                is_stable_flag = "stable" in flags_lower
                is_fast_flag = "fast" in flags_lower
                
                if is_guard_flag and is_exit_flag:
                    both_guard_exit_count += 1
                elif is_guard_flag:
                    guard_count += 1
                elif is_exit_flag:
                    exit_count += 1
                elif is_running_flag:
                    middle_count += 1
                
                asn_raw = relay_data.get("as", None)
                asn = None
                if asn_raw:
                    if isinstance(asn_raw, int):
                        asn = asn_raw
                    elif isinstance(asn_raw, str):
                        asn_str = asn_raw.replace("AS", "").strip()
                        try:
                            asn = int(asn_str)
                        except (ValueError, TypeError):
                            asn = None
                
                relay_dict = {
                    "id": fingerprint,
                    "nickname": relay_data.get("nickname", relay_data.get("n", "")),
                    "ip_address": ip_address,
                    "port": port,
                    "is_guard": is_guard_flag,
                    "is_exit": is_exit_flag,
                    "is_middle": is_running_flag and not is_guard_flag and not is_exit_flag,
                    "is_stable": is_stable_flag,
                    "is_fast": is_fast_flag,
                    "is_valid": is_running or "valid" in flags_lower or is_running_flag,
                    "bandwidth": relay_data.get("observed_bandwidth", 0),
                    "uptime": relay_data.get("uptime", 0),
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "asn": asn,  # Parsed integer ASN
                    "as_name": relay_data.get("as_name", None),
                    "country": relay_data.get("country", ""),
                    "family": json.dumps(relay_data.get("family", [])),
                    "consensus_weight": relay_data.get("consensus_weight", 0),
                    "consensus_data": json.dumps(relay_data),
                    "updated_at": datetime.now(timezone.utc)
                }
                batch_values.append(relay_dict)
                stored_count += 1
            
            if not batch_values:
                print(f"  ⚠ Batch {batch_num + 1} had no valid relays, skipping...")
                continue
            
            try:
                print(f"  Executing bulk upsert for batch {batch_num + 1}/{total_batches} ({len(batch_values)} relays)...")
                stmt = pg_insert(Relay).values(batch_values)
                stmt = stmt.on_conflict_do_update(
                    index_elements=['id'],
                    set_={
                        'nickname': stmt.excluded.nickname,
                        'ip_address': stmt.excluded.ip_address,
                        'port': stmt.excluded.port,
                        'is_guard': stmt.excluded.is_guard,
                        'is_exit': stmt.excluded.is_exit,
                        'is_middle': stmt.excluded.is_middle,
                        'is_stable': stmt.excluded.is_stable,
                        'is_fast': stmt.excluded.is_fast,
                        'is_valid': stmt.excluded.is_valid,
                        'bandwidth': stmt.excluded.bandwidth,
                        'uptime': stmt.excluded.uptime,
                        'first_seen': stmt.excluded.first_seen,
                        'last_seen': stmt.excluded.last_seen,
                        'asn': stmt.excluded.asn,
                        'as_name': stmt.excluded.as_name,
                        'country': stmt.excluded.country,
                        'family': stmt.excluded.family,
                        'consensus_weight': stmt.excluded.consensus_weight,
                        'consensus_data': stmt.excluded.consensus_data,
                        'updated_at': stmt.excluded.updated_at
                    }
                )
                import time, asyncio
                start_time = time.time()
                try:
                    await asyncio.wait_for(db.execute(stmt), timeout=60.0)
                    await db.commit()
                    elapsed = time.time() - start_time
                    print(f"  ✓ Batch {batch_num + 1}/{total_batches} completed in {elapsed:.2f}s ({len(batch_values)} relays)")
                    print(f"     Progress: {((batch_num + 1) / total_batches * 100):.1f}%")
                    redis = await self._get_redis()
                    if redis:
                        try:
                            percent = int(((batch_num + 1) / total_batches) * 100)
                            await redis.set("tor:refresh:progress", json.dumps({"percent": percent, "phase": "store"}))
                        except Exception:
                            pass
                    else:
                        percent = int(((batch_num + 1) / total_batches) * 100)
                        TorCollector.set_refresh_progress(percent, "store")
                except asyncio.TimeoutError:
                    print(f"  ⚠ Batch {batch_num + 1} timed out after 60s, trying individual inserts...")
                    await db.rollback()
                    raise Exception("Batch timeout")
            except Exception as e:
                import traceback
                error_trace = traceback.format_exc()
                print(f"  ✗ Error in batch {batch_num + 1}: {e}")
                print(f"  Error details: {error_trace}")
                try:
                    await db.rollback()
                except Exception as rollback_error:
                    print(f"  ⚠ Rollback warning: {rollback_error}")
                print(f"  Attempting individual inserts for batch {batch_num + 1}...")
                individual_success = 0
                for idx, relay_dict in enumerate(batch_values):
                    try:
                        relay = Relay(**relay_dict)
                        db.add(relay)
                        await db.flush()
                        await db.commit()
                        individual_success += 1
                    except Exception:
                        try:
                            await db.rollback()
                        except Exception:
                            pass
                        continue
                print(f"  ✓ Batch {batch_num + 1} completed via individual inserts ({individual_success}/{len(batch_values)} relays)")
        else:
            individual_success = 0
            for relay_dict in batch_values:
                try:
                    result = await db.execute(select(Relay).where(Relay.id == relay_dict['id']))
                    existing = result.scalar_one_or_none()
                    if existing:
                        for k, v in relay_dict.items():
                            setattr(existing, k, v)
                        await db.flush()
                        await db.commit()
                    else:
                        relay = Relay(**relay_dict)
                        db.add(relay)
                        await db.flush()
                        await db.commit()
                        individual_success += 1
                except Exception:
                    try:
                        await db.rollback()
                    except Exception:
                        pass
                    continue
            print(f"  ✓ Batch {batch_num + 1}/{total_batches} stored (sqlite fallback)")
        
        print(f"\n{'='*60}")
        print(f"RELAY STORAGE SUMMARY")
        print(f"{'='*60}")
        print(f"Total relays stored: {stored_count}")
        print(f"Skipped (invalid): {skipped_count}")
        print(f"\nRelay Types:")
        print(f"  Guards: {guard_count}")
        print(f"  Exits: {exit_count}")
        print(f"  Middle: {middle_count}")
        print(f"  Both Guard+Exit: {both_guard_exit_count}")
        print(f"{'='*60}\n")
        
        return stored_count
    
    async def get_active_exits(self, start_time: datetime, end_time: datetime) -> List[Relay]:
        """Get exit relays active during time window (with caching)"""
        redis = await self._get_redis()
        
        # Try cached all-exits list first (much faster)
        if redis:
            try:
                cached_list = await redis.get("tor:relays:all_exits_list")
                if cached_list:
                    exit_ids = json.loads(cached_list)
                    if exit_ids:
                        # For time filtering, use cached metadata if available
                        cached_meta = await redis.get("tor:relays:all_exits")
                        if cached_meta:
                            relay_data = json.loads(cached_meta)
                            # Filter by time window in memory
                            filtered_ids = []
                            for r_data in relay_data:
                                if r_data['id'] in exit_ids:
                                    first_seen = datetime.fromisoformat(r_data['first_seen']) if r_data.get('first_seen') else None
                                    last_seen = datetime.fromisoformat(r_data['last_seen']) if r_data.get('last_seen') else None
                                    if first_seen and last_seen:
                                        if last_seen >= start_time and first_seen <= end_time:
                                            filtered_ids.append(r_data['id'])
                            
                            if filtered_ids:
                                async with dbconn.AsyncSessionLocal() as db:
                                    from sqlalchemy import select
                                    result = await db.execute(
                                        select(Relay).where(Relay.id.in_(filtered_ids)).limit(100)
                                    )
                                    return list(result.scalars().all())
                        else:
                            # No metadata, just return all cached exits (time filtering skipped for speed)
                            async with dbconn.AsyncSessionLocal() as db:
                                from sqlalchemy import select
                                result = await db.execute(
                                    select(Relay).where(Relay.id.in_(exit_ids)).limit(100)
                                )
                                return list(result.scalars().all())
            except Exception:
                pass
        
        # Fallback to database query (only if cache miss)
        async with dbconn.AsyncSessionLocal() as db:
            from sqlalchemy import select, and_
            
            result = await db.execute(
                select(Relay).where(
                    and_(
                        Relay.is_exit == True,
                        Relay.is_valid == True,
                        Relay.last_seen >= start_time,
                        Relay.first_seen <= end_time
                    )
                ).limit(100)
            )
            exits = list(result.scalars().all())
            
            # Update cache for future use
            if redis and exits:
                try:
                    exit_ids = [r.id for r in exits]
                    exit_data = [{
                        'id': r.id,
                        'first_seen': r.first_seen.isoformat() if r.first_seen else None,
                        'last_seen': r.last_seen.isoformat() if r.last_seen else None
                    } for r in exits]
                    await redis.setex("tor:relays:all_exits_list", 1800, json.dumps(exit_ids))
                    await redis.setex("tor:relays:all_exits", 1800, json.dumps(exit_data))
                except Exception:
                    pass
            
            return exits
    
    async def get_guards(self) -> List[Relay]:
        """Get all guard relays (with caching)"""
        redis = await self._get_redis()
        if redis:
            try:
                cached = await redis.get("tor:relays:guards_full")
                if cached:
                    import json
                    guard_ids = json.loads(cached)
                    async with dbconn.AsyncSessionLocal() as db:
                        from sqlalchemy import select
                        result = await db.execute(
                            select(Relay).where(Relay.id.in_(guard_ids))
                        )
                        return list(result.scalars().all())
            except Exception:
                pass
        
        async with dbconn.AsyncSessionLocal() as db:
            from sqlalchemy import select
            
            result = await db.execute(
                select(Relay).where(
                    Relay.is_guard == True,
                    Relay.is_valid == True
                ).limit(1000)
            )
            guards = list(result.scalars().all())
            
            # Cache guard IDs
            if redis and guards:
                try:
                    guard_ids = [g.id for g in guards]
                    await redis.setex("tor:relays:guards_full", 1800, json.dumps(guard_ids))
                except Exception:
                    pass
            
            return guards
    
    async def cache_consensus(self):
        """Cache consensus data in Redis"""
        from database.connection import redis_client
        if redis_client is None:
            return  # Redis not available, skip caching
        redis = redis_client
        async with dbconn.AsyncSessionLocal() as db:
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
            
            try:
                types = [None, "guard", "exit"]
                sizes = [100, 200, 300]
                from sqlalchemy import select, func
                result_valid_all = await db.execute(select(Relay).where(Relay.is_valid == True))
                all_relays = list(result_valid_all.scalars().all())
                # Preload recent analysis results once
                from database.models import AnalysisResult
                ar_result = await db.execute(
                    select(AnalysisResult).order_by(AnalysisResult.analysis_timestamp.desc()).limit(500)
                )
                analysis_list = list(ar_result.scalars().all())
                def build_map(rel_subset):
                    nodes = []
                    for r in rel_subset:
                        node_type = "middle"
                        if r.is_guard:
                            node_type = "guard"
                        elif r.is_exit:
                            node_type = "exit"
                        nodes.append({
                            "id": r.id,
                            "label": r.nickname or (r.id[:8] if r.id else ""),
                            "ip": r.ip_address,
                            "type": node_type,
                            "bandwidth": r.bandwidth or 1000,
                            "country": r.country or "Unknown",
                            "confidence": 0.7
                        })
                    id_set = {n["id"] for n in nodes}
                    edges = []
                    seen = set()
                    # Build edges from already-fetched analysis_list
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
                    return {
                        "nodes": nodes,
                        "edges": edges,
                        "total": len(rel_subset)
                    }
                # Types and sizes
                for t in types:
                    if t == "guard":
                        base = [r for r in all_relays if r.is_guard]
                    elif t == "exit":
                        base = [r for r in all_relays if r.is_exit]
                    else:
                        base = all_relays
                    base.sort(key=lambda r: (r.bandwidth or 0), reverse=True)
                    for n in sizes:
                        map_data = build_map(base[:min(n, len(base))])
                        cache_key = f"tor:relay_map:{t or 'all'}:{n}::"
                        await redis.setex(cache_key, 1800, json.dumps(map_data))
                # Bandwidth tiers: top100/top200/top300
                sorted_all = sorted(all_relays, key=lambda r: (r.bandwidth or 0), reverse=True)
                for n in sizes:
                    map_data = build_map(sorted_all[:min(n, len(sorted_all))])
                    cache_key = f"tor:relay_map:all:{n}::top{n}"
                    await redis.setex(cache_key, 1800, json.dumps(map_data))
                # Top countries by count (limit 10)
                country_counts = {}
                for r in all_relays:
                    c = (r.country or "Unknown")
                    country_counts[c] = country_counts.get(c, 0) + 1
                top_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:10]
                for code, _cnt in top_countries:
                    subset = [r for r in all_relays if (r.country or "Unknown") == code]
                    subset.sort(key=lambda r: (r.bandwidth or 0), reverse=True)
                    map_data = build_map(subset[:min(300, len(subset))])
                    cache_key = f"tor:relay_map:all:300:{code}:"
                    await redis.setex(cache_key, 1800, json.dumps(map_data))
            except Exception:
                pass

