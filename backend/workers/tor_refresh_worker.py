import asyncio
import logging
from config.settings import settings
from services.tor_collector import TorCollector

logger = logging.getLogger(__name__)

async def start_tor_refresh_worker():
    collector = TorCollector()
    await asyncio.sleep(60)
    while True:
        redis = None
        try:
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Background worker: Refreshing Tor network data...')
            from database.connection import get_redis
            redis = await get_redis()
            if redis:
                try:
                    await redis.set('tor:refresh:mode', 'background')
                except Exception:
                    pass
            await collector.collect_all()
            await collector.cache_consensus()
            from database.connection import redis_client
            if redis_client:
                try:
                    try:
                        cursor = 0
                        while True:
                            cursor, keys = await redis_client.scan(cursor=cursor, match='tor:relay_map*')
                            if keys:
                                await redis_client.delete(*keys)
                            if cursor == 0:
                                break
                    except Exception:
                        await redis_client.delete('tor:relay_map')
                except:
                    pass
            if getattr(settings, 'TOR_COLLECT_VERBOSE', False):
                logger.info('Background worker: Tor data refresh complete')
        except Exception as e:
            logger.warning('Background worker: Error refreshing Tor data: %s', e)
        finally:
            if redis:
                try:
                    await redis.delete('tor:refresh:mode')
                except Exception:
                    pass
        await asyncio.sleep(settings.TOR_REFRESH_INTERVAL)
