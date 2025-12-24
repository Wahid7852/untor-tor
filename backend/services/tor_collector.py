import aiohttp
import asyncio
from datetime import datetime, timezone
from typing import List, Dict, Optional
import json
import logging
from config.settings import settings
from database.models import Relay
from sqlalchemy.ext.asyncio import AsyncSession
import database.connection as dbconn
logger = logging.getLogger(__name__)

class TorCollector:
    CACHE_KEY_LAST_REFRESH = 'tor:relays:last_refresh'
    CACHE_KEY_RELAY_COUNT = 'tor:relays:count'
    CACHE_KEY_RELAY_IPS = 'tor:relays:ip_addresses'
    ONIONOO_ETAG_KEY = 'tor:onionoo:etag'
    ONIONOO_LAST_MODIFIED_KEY = 'tor:onionoo:last_modified'

    def __init__(self):
        self.consensus_url = settings.TOR_CONSENSUS_URL
        self.onionoo_url = settings.ONIONOO_URL
        self.refresh_lock = asyncio.Lock()
        global _refresh_state
        if '_refresh_state' not in globals():
            _refresh_state = {'status': None, 'progress': None}

    @staticmethod
    def set_refresh_status(status: str):
        global _refresh_state
        _refresh_state['status'] = status

    @staticmethod
    def set_refresh_progress(percent: int, phase: str, message: Optional[str]=None):
        global _refresh_state
        _refresh_state['progress'] = {'percent': percent, 'phase': phase}
        if message:
            _refresh_state['progress']['message'] = message

    @staticmethod
    def get_refresh_state():
        global _refresh_state
        return _refresh_state or {'status': None, 'progress': None}

    async def _get_redis(self):
        return await dbconn.get_redis()

    async def is_refresh_needed(self, force: bool=False) -> bool:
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
        redis = await self._get_redis()
        if not redis:
            return
        try:
            now = datetime.now(timezone.utc).isoformat()
            await redis.setex(self.CACHE_KEY_LAST_REFRESH, settings.RELAY_CACHE_TTL * 2, now)
            await redis.setex(self.CACHE_KEY_RELAY_COUNT, settings.RELAY_CACHE_TTL * 2, str(relay_count))
            ip_list = list(relay_ips)[:10000]
            await redis.setex(self.CACHE_KEY_RELAY_IPS, settings.RELAY_CACHE_TTL * 2, json.dumps(ip_list))
        except Exception as e:
            logger.warning('Failed to update cache: %s', e)

    async def collect_all(self, force: bool=False):
        if self.refresh_lock.locked():
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Refresh already in progress, skipping duplicate request.')
            return
        async with self.refresh_lock:
            if not await self.is_refresh_needed(force=force):
                if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                    logger.info('Relay data is fresh, skipping refresh.')
                return
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Starting Tor data collection...')
            redis = await self._get_redis()
            if redis:
                try:
                    await redis.set('tor:refresh:status', 'running')
                    await redis.set('tor:refresh:progress', json.dumps({'percent': 0, 'phase': 'fetch'}))
                except Exception:
                    pass
            else:
                TorCollector.set_refresh_status('running')
                TorCollector.set_refresh_progress(0, 'fetch')
            try:
                store_timeout = int(getattr(settings, 'TOR_COLLECT_STORE_TIMEOUT', 1800) or 0)
                overall_timeout = 600
                if store_timeout > 0:
                    overall_timeout = max(overall_timeout, store_timeout + 180)
                relay_count = await asyncio.wait_for(self.collect_onionoo(), timeout=overall_timeout)
            except asyncio.TimeoutError:
                logger.error('Tor data collection timed out.')
                if redis:
                    try:
                        await redis.set('tor:refresh:status', 'error')
                        await redis.set('tor:refresh:progress', json.dumps({'percent': 0, 'phase': 'error', 'message': 'Timed out fetching Tor data'}))
                    except Exception:
                        pass
                else:
                    TorCollector.set_refresh_status('error')
                    TorCollector.set_refresh_progress(0, 'error', 'Timed out fetching Tor data')
                return
            except Exception as e:
                if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                    logger.exception('Tor data collection failed: %s', e)
                else:
                    logger.error('Tor data collection failed: %s', e)
                if redis:
                    try:
                        await redis.set('tor:refresh:status', 'error')
                        await redis.set('tor:refresh:progress', json.dumps({'percent': 0, 'phase': 'error', 'message': 'Tor refresh failed'}))
                    except Exception:
                        pass
                else:
                    TorCollector.set_refresh_status('error')
                    TorCollector.set_refresh_progress(0, 'error', 'Tor refresh failed')
                return
            if relay_count and relay_count > 0:
                async with dbconn.AsyncSessionLocal() as db:
                    from sqlalchemy import select
                    result = await db.execute(select(Relay.ip_address).where(Relay.is_valid == True))
                    relay_ips = {ip for ip, in result.all()}
                    await self._update_cache(relay_count, relay_ips)
            if redis:
                try:
                    await redis.set('tor:refresh:progress', json.dumps({'percent': 100, 'phase': 'store'}))
                    await redis.set('tor:refresh:status', 'complete')
                except Exception:
                    pass
            else:
                TorCollector.set_refresh_progress(100, 'store')
                TorCollector.set_refresh_status('complete')
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Tor data collection complete')

    async def collect_onionoo(self) -> int:
        try:
            timeout = aiohttp.ClientTimeout(total=480, connect=60, sock_read=180)
            attempts = 2
            for attempt in range(1, attempts + 1):
                try:
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                            logger.info('Fetching relay data from %s/details... (attempt %s/%s)', self.onionoo_url, attempt, attempts)
                        headers = {'Accept-Encoding': 'gzip, deflate'}
                        redis = await self._get_redis()
                        if redis:
                            try:
                                etag = await redis.get(self.ONIONOO_ETAG_KEY)
                                last_mod = await redis.get(self.ONIONOO_LAST_MODIFIED_KEY)
                                if etag:
                                    headers['If-None-Match'] = etag
                                if last_mod:
                                    headers['If-Modified-Since'] = last_mod
                            except Exception:
                                pass
                        async with session.get(f'{self.onionoo_url}/details?type=relay', headers=headers) as response:
                            if response.status == 200:
                                if redis:
                                    try:
                                        await redis.set('tor:refresh:progress', json.dumps({'percent': 10, 'phase': 'fetch', 'message': 'Downloading relay data...'}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(10, 'fetch', 'Downloading relay data...')
                                data = await response.json()
                                if redis:
                                    try:
                                        await redis.set('tor:refresh:progress', json.dumps({'percent': 20, 'phase': 'fetch', 'message': 'Parsing relay data...'}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(20, 'fetch', 'Parsing relay data...')
                                if redis:
                                    try:
                                        etag_hdr = response.headers.get('ETag')
                                        last_mod_hdr = response.headers.get('Last-Modified')
                                        if etag_hdr:
                                            await redis.set(self.ONIONOO_ETAG_KEY, etag_hdr)
                                        if last_mod_hdr:
                                            await redis.set(self.ONIONOO_LAST_MODIFIED_KEY, last_mod_hdr)
                                    except Exception:
                                        pass
                                relays = data.get('relays', [])
                                if not relays:
                                    logger.warning('No relays returned from Onionoo API')
                                    return 0
                                if redis:
                                    try:
                                        await redis.set('tor:refresh:progress', json.dumps({'percent': 30, 'phase': 'store', 'message': f'Storing {len(relays)} relays in database...'}))
                                    except Exception:
                                        pass
                                else:
                                    TorCollector.set_refresh_progress(30, 'store', f'Storing {len(relays)} relays in database...')
                                async with dbconn.AsyncSessionLocal() as db:
                                    try:
                                        store_timeout = int(getattr(settings, 'TOR_COLLECT_STORE_TIMEOUT', 1800) or 0)
                                        if store_timeout > 0:
                                            stored_count = await asyncio.wait_for(self._store_relays(db, relays), timeout=store_timeout)
                                        else:
                                            stored_count = await self._store_relays(db, relays)
                                    except asyncio.TimeoutError:
                                        logger.error('Storing relays timed out.')
                                        if redis:
                                            try:
                                                await redis.set('tor:refresh:status', 'error')
                                                await redis.set('tor:refresh:progress', json.dumps({'percent': 50, 'phase': 'error', 'message': 'Timed out storing relays'}))
                                            except Exception:
                                                pass
                                        else:
                                            TorCollector.set_refresh_status('error')
                                            TorCollector.set_refresh_progress(50, 'error', 'Timed out storing relays')
                                        raise
                                    if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                                        logger.info('Successfully stored %s relays in database', stored_count)
                                    return stored_count
                            elif response.status == 304:
                                async with dbconn.AsyncSessionLocal() as db:
                                    from sqlalchemy import select, func
                                    count_result = await db.execute(select(func.count(Relay.id)).where(Relay.is_valid == True))
                                    return count_result.scalar() or 0
                            else:
                                error_text = await response.text()
                                raise Exception(f'Onionoo API returned status {response.status}: {error_text}')
                except asyncio.TimeoutError:
                    logger.warning('Attempt %s timed out while fetching Onionoo data.', attempt)
                    if attempt == attempts:
                        raise Exception('Request to Onionoo API timed out after extended wait. The API may be slow or unreachable.')
                    await asyncio.sleep(2)
                    continue
                except aiohttp.ClientError as e:
                    if attempt == attempts:
                        raise Exception(f'Network error connecting to Onionoo API: {str(e)}')
                    await asyncio.sleep(2)
                    continue
            raise Exception('Failed to fetch Onionoo data after retries.')
        except Exception as e:
            import traceback
            error_trace = traceback.format_exc()
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.error('ERROR in collect_onionoo: %s\n%s', str(e), error_trace)
            else:
                logger.error('ERROR in collect_onionoo: %s', str(e))
            raise Exception(f'Error collecting Onionoo data: {str(e)}. Full traceback in server logs.')

    async def _store_relays(self, db: AsyncSession, relays: List[Dict]) -> int:
        from sqlalchemy import select
        dialect_name = None
        try:
            dialect_name = getattr(getattr(getattr(dbconn, 'engine', None), 'dialect', None), 'name', None)
        except Exception:
            dialect_name = None

        verbose = bool(getattr(settings, 'TOR_COLLECT_VERBOSE', False))
        try:
            batch_size = max(25, int(getattr(settings, 'TOR_COLLECT_BATCH_SIZE', 200) or 25))
        except Exception:
            batch_size = 25
        try:
            exec_timeout = float(getattr(settings, 'TOR_COLLECT_DB_BATCH_TIMEOUT', 180.0) or 180.0)
        except Exception:
            exec_timeout = 180.0

        stored_count = 0
        skipped_count = 0
        guard_count = 0
        exit_count = 0
        middle_count = 0
        both_guard_exit_count = 0
        parsed_rows = []

        for relay_data in relays:
            fingerprint = relay_data.get('fingerprint', relay_data.get('f', ''))
            if not fingerprint:
                skipped_count += 1
                continue
            flags = relay_data.get('flags', [])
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
            is_running = relay_data.get('running', relay_data.get('r', False))
            first_seen = None
            last_seen = None
            if relay_data.get('first_seen'):
                first_seen = datetime.fromisoformat(relay_data['first_seen'].replace('Z', '+00:00'))
            if relay_data.get('last_seen'):
                last_seen = datetime.fromisoformat(relay_data['last_seen'].replace('Z', '+00:00'))
            ip_address = ''
            port = 0
            or_addresses = relay_data.get('or_addresses', relay_data.get('a', []))
            if or_addresses and len(or_addresses) > 0:
                first_addr = or_addresses[0]
                if first_addr.startswith('[') and ']' in first_addr:
                    parts = first_addr.rsplit(']:', 1)
                    if len(parts) == 2:
                        ip_address = parts[0][1:]
                        try:
                            port = int(parts[1])
                        except Exception:
                            port = 0
                    else:
                        ip_address = first_addr.strip('[]')
                elif ':' in first_addr:
                    if first_addr.count(':') > 1 and (not first_addr.startswith('[')):
                        parts = first_addr.rsplit(':', 1)
                        if len(parts) == 2:
                            ip_address = parts[0]
                            try:
                                port = int(parts[1])
                            except Exception:
                                port = 0
                        else:
                            ip_address = first_addr
                    else:
                        parts = first_addr.split(':')
                        if len(parts) == 2:
                            ip_address = parts[0]
                            try:
                                port = int(parts[1])
                            except Exception:
                                port = 0
                        else:
                            ip_address = first_addr
                else:
                    ip_address = first_addr
            if port == 0:
                port = relay_data.get('or_port', relay_data.get('orport', 0))
                if isinstance(port, str):
                    try:
                        port = int(port)
                    except Exception:
                        port = 0
            is_guard_flag = 'guard' in flags_lower
            is_exit_flag = 'exit' in flags_lower
            is_running_flag = 'running' in flags_lower
            is_stable_flag = 'stable' in flags_lower
            is_fast_flag = 'fast' in flags_lower
            if is_guard_flag and is_exit_flag:
                both_guard_exit_count += 1
            elif is_guard_flag:
                guard_count += 1
            elif is_exit_flag:
                exit_count += 1
            elif is_running_flag:
                middle_count += 1
            asn_raw = relay_data.get('as', None)
            asn = None
            if asn_raw:
                if isinstance(asn_raw, int):
                    asn = asn_raw
                elif isinstance(asn_raw, str):
                    asn_str = asn_raw.replace('AS', '').strip()
                    try:
                        asn = int(asn_str)
                    except (ValueError, TypeError):
                        asn = None
            parsed_rows.append({
                'id': fingerprint,
                'nickname': relay_data.get('nickname', relay_data.get('n', '')),
                'ip_address': ip_address,
                'port': port,
                'is_guard': is_guard_flag,
                'is_exit': is_exit_flag,
                'is_middle': is_running_flag and (not is_guard_flag) and (not is_exit_flag),
                'is_stable': is_stable_flag,
                'is_fast': is_fast_flag,
                'is_valid': is_running or 'valid' in flags_lower or is_running_flag,
                'bandwidth': relay_data.get('observed_bandwidth', 0),
                'uptime': relay_data.get('uptime', 0),
                'first_seen': first_seen,
                'last_seen': last_seen,
                'asn': asn,
                'as_name': relay_data.get('as_name', None),
                'country': relay_data.get('country', ''),
                'family': json.dumps(relay_data.get('family', [])),
                'consensus_weight': relay_data.get('consensus_weight', 0),
                'consensus_data': json.dumps(relay_data),
                'updated_at': datetime.now(timezone.utc)
            })

        stored_count = len(parsed_rows)
        if stored_count == 0:
            return 0

        redis = await self._get_redis()
        last_percent = -1

        if dialect_name == 'postgresql':
            from sqlalchemy.dialects.postgresql import insert as pg_insert

            async def upsert_chunk(rows: List[Dict]):
                if not rows:
                    return
                stmt = pg_insert(Relay).values(rows)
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
                try:
                    await asyncio.wait_for(db.execute(stmt), timeout=exec_timeout)
                    await db.commit()
                except asyncio.TimeoutError:
                    await db.rollback()
                    if len(rows) <= 25:
                        raise
                    mid = len(rows) // 2
                    await upsert_chunk(rows[:mid])
                    await upsert_chunk(rows[mid:])
                except Exception:
                    await db.rollback()
                    if len(rows) <= 25:
                        raise
                    mid = len(rows) // 2
                    await upsert_chunk(rows[:mid])
                    await upsert_chunk(rows[mid:])

            total = stored_count
            for i in range(0, total, batch_size):
                chunk = parsed_rows[i:i + batch_size]
                try:
                    await upsert_chunk(chunk)
                except Exception as e:
                    if verbose:
                        logger.exception('Failed storing a relay chunk: %s', e)
                    else:
                        logger.error('Failed storing a relay chunk: %s', e)
                percent = int(min(100, ((i + len(chunk)) / total) * 100))
                if percent != last_percent:
                    last_percent = percent
                    if redis:
                        try:
                            await redis.set('tor:refresh:progress', json.dumps({'percent': percent, 'phase': 'store'}))
                        except Exception:
                            pass
                    else:
                        TorCollector.set_refresh_progress(percent, 'store')
        elif dialect_name == 'sqlite':
            from sqlalchemy.dialects.sqlite import insert as sqlite_insert

            async def upsert_chunk(rows: List[Dict]):
                if not rows:
                    return
                stmt = sqlite_insert(Relay).values(rows)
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
                try:
                    await asyncio.wait_for(db.execute(stmt), timeout=exec_timeout)
                    await db.commit()
                except asyncio.TimeoutError:
                    await db.rollback()
                    if len(rows) <= 25:
                        raise
                    mid = len(rows) // 2
                    await upsert_chunk(rows[:mid])
                    await upsert_chunk(rows[mid:])
                except Exception:
                    await db.rollback()
                    if len(rows) <= 25:
                        raise
                    mid = len(rows) // 2
                    await upsert_chunk(rows[:mid])
                    await upsert_chunk(rows[mid:])

            total = stored_count
            for i in range(0, total, batch_size):
                chunk = parsed_rows[i:i + batch_size]
                try:
                    await upsert_chunk(chunk)
                except Exception as e:
                    if verbose:
                        logger.exception('Failed storing a relay chunk: %s', e)
                    else:
                        logger.error('Failed storing a relay chunk: %s', e)
                percent = int(min(100, ((i + len(chunk)) / total) * 100))
                if percent != last_percent:
                    last_percent = percent
                    if redis:
                        try:
                            await redis.set('tor:refresh:progress', json.dumps({'percent': percent, 'phase': 'store'}))
                        except Exception:
                            pass
                    else:
                        TorCollector.set_refresh_progress(percent, 'store')
        else:
            for i in range(0, stored_count, batch_size):
                chunk = parsed_rows[i:i + batch_size]
                try:
                    for row in chunk:
                        result = await db.execute(select(Relay).where(Relay.id == row['id']))
                        existing = result.scalar_one_or_none()
                        if existing:
                            for k, v in row.items():
                                setattr(existing, k, v)
                        else:
                            db.add(Relay(**row))
                    await db.commit()
                except Exception:
                    try:
                        await db.rollback()
                    except Exception:
                        pass
                percent = int(min(100, ((i + len(chunk)) / stored_count) * 100))
                if percent != last_percent:
                    last_percent = percent
                    if redis:
                        try:
                            await redis.set('tor:refresh:progress', json.dumps({'percent': percent, 'phase': 'store'}))
                        except Exception:
                            pass
                    else:
                        TorCollector.set_refresh_progress(percent, 'store')

        if verbose:
            logger.info('Relay storage summary: stored=%s skipped=%s guards=%s exits=%s middles=%s both_guard_exit=%s', stored_count, skipped_count, guard_count, exit_count, middle_count, both_guard_exit_count)
        return stored_count

    async def get_active_exits(self, start_time: datetime, end_time: datetime) -> List[Relay]:
        redis = await self._get_redis()
        if redis:
            try:
                cached_list = await redis.get('tor:relays:all_exits_list')
                if cached_list:
                    exit_ids = json.loads(cached_list)
                    if exit_ids:
                        cached_meta = await redis.get('tor:relays:all_exits')
                        if cached_meta:
                            relay_data = json.loads(cached_meta)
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
                                    result = await db.execute(select(Relay).where(Relay.id.in_(filtered_ids)).limit(100))
                                    return list(result.scalars().all())
                        else:
                            async with dbconn.AsyncSessionLocal() as db:
                                from sqlalchemy import select
                                result = await db.execute(select(Relay).where(Relay.id.in_(exit_ids)).limit(100))
                                return list(result.scalars().all())
            except Exception:
                pass
        async with dbconn.AsyncSessionLocal() as db:
            from sqlalchemy import select, and_
            result = await db.execute(select(Relay).where(and_(Relay.is_exit == True, Relay.is_valid == True, Relay.last_seen >= start_time, Relay.first_seen <= end_time)).limit(100))
            exits = list(result.scalars().all())
            if redis and exits:
                try:
                    exit_ids = [r.id for r in exits]
                    exit_data = [{'id': r.id, 'first_seen': r.first_seen.isoformat() if r.first_seen else None, 'last_seen': r.last_seen.isoformat() if r.last_seen else None} for r in exits]
                    await redis.setex('tor:relays:all_exits_list', 1800, json.dumps(exit_ids))
                    await redis.setex('tor:relays:all_exits', 1800, json.dumps(exit_data))
                except Exception:
                    pass
            return exits

    async def get_guards(self) -> List[Relay]:
        redis = await self._get_redis()
        if redis:
            try:
                cached = await redis.get('tor:relays:guards_full')
                if cached:
                    import json
                    guard_ids = json.loads(cached)
                    async with dbconn.AsyncSessionLocal() as db:
                        from sqlalchemy import select
                        result = await db.execute(select(Relay).where(Relay.id.in_(guard_ids)))
                        return list(result.scalars().all())
            except Exception:
                pass
        async with dbconn.AsyncSessionLocal() as db:
            from sqlalchemy import select
            result = await db.execute(select(Relay).where(Relay.is_guard == True, Relay.is_valid == True).limit(1000))
            guards = list(result.scalars().all())
            if redis and guards:
                try:
                    guard_ids = [g.id for g in guards]
                    await redis.setex('tor:relays:guards_full', 1800, json.dumps(guard_ids))
                except Exception:
                    pass
            return guards

    async def cache_consensus(self):
        from database.connection import redis_client
        if redis_client is None:
            return
        redis = redis_client
        async with dbconn.AsyncSessionLocal() as db:
            from sqlalchemy import select
            result = await db.execute(select(Relay))
            relays = result.scalars().all()
            consensus_data = {'timestamp': datetime.now(timezone.utc).isoformat(), 'relays': [{'fingerprint': r.id, 'ip': r.ip_address, 'is_exit': r.is_exit, 'is_guard': r.is_guard, 'bandwidth': r.bandwidth, 'last_seen': r.last_seen.isoformat() if r.last_seen else None} for r in relays]}
            await redis.setex('tor:consensus', settings.CONSENSUS_CACHE_TTL, json.dumps(consensus_data))
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Cached consensus data in Redis')
            try:
                types = [None, 'guard', 'exit']
                sizes = [100, 200, 300]
                from sqlalchemy import select, func
                result_valid_all = await db.execute(select(Relay).where(Relay.is_valid == True))
                all_relays = list(result_valid_all.scalars().all())
                from database.models import AnalysisResult
                ar_result = await db.execute(select(AnalysisResult).order_by(AnalysisResult.analysis_timestamp.desc()).limit(500))
                analysis_list = list(ar_result.scalars().all())

                def build_map(rel_subset):
                    nodes = []
                    for r in rel_subset:
                        node_type = 'middle'
                        if r.is_guard:
                            node_type = 'guard'
                        elif r.is_exit:
                            node_type = 'exit'
                        nodes.append({'id': r.id, 'label': r.nickname or (r.id[:8] if r.id else ''), 'ip': r.ip_address, 'type': node_type, 'bandwidth': r.bandwidth or 1000, 'country': r.country or 'Unknown', 'confidence': 0.7})
                    id_set = {n['id'] for n in nodes}
                    edges = []
                    seen = set()
                    for ar in analysis_list:
                        src = ar.guard_fingerprint
                        dst = ar.exit_fingerprint
                        if src and dst and (src in id_set) and (dst in id_set):
                            key = (src, dst, 'analysis')
                            if key not in seen:
                                c = ar.path_confidence if ar.path_confidence is not None else ar.exit_match_score
                                edges.append({'source': src, 'target': dst, 'type': 'analysis', 'confidence': float(c) if c is not None else 0.7})
                                seen.add(key)
                    return {'nodes': nodes, 'edges': edges, 'total': len(rel_subset)}
                for t in types:
                    if t == 'guard':
                        base = [r for r in all_relays if r.is_guard]
                    elif t == 'exit':
                        base = [r for r in all_relays if r.is_exit]
                    else:
                        base = all_relays
                    base.sort(key=lambda r: r.bandwidth or 0, reverse=True)
                    for n in sizes:
                        map_data = build_map(base[:min(n, len(base))])
                        cache_key = f"tor:relay_map:{t or 'all'}:{n}::"
                        await redis.setex(cache_key, 1800, json.dumps(map_data))
                sorted_all = sorted(all_relays, key=lambda r: r.bandwidth or 0, reverse=True)
                for n in sizes:
                    map_data = build_map(sorted_all[:min(n, len(sorted_all))])
                    cache_key = f'tor:relay_map:all:{n}::top{n}'
                    await redis.setex(cache_key, 1800, json.dumps(map_data))
                country_counts = {}
                for r in all_relays:
                    c = r.country or 'Unknown'
                    country_counts[c] = country_counts.get(c, 0) + 1
                top_countries = sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:10]
                for code, _cnt in top_countries:
                    subset = [r for r in all_relays if (r.country or 'Unknown') == code]
                    subset.sort(key=lambda r: r.bandwidth or 0, reverse=True)
                    map_data = build_map(subset[:min(300, len(subset))])
                    cache_key = f'tor:relay_map:all:300:{code}:'
                    await redis.setex(cache_key, 1800, json.dumps(map_data))
            except Exception:
                pass
