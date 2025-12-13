"""
Background worker for periodic Tor data refresh
"""
import asyncio
from config.settings import settings
from services.tor_collector import TorCollector


async def start_tor_refresh_worker():
    """Start background worker to refresh Tor data periodically (optional)"""
    collector = TorCollector()
    
    # Wait a bit before first refresh to let server start up
    await asyncio.sleep(60)
    
    while True:
        try:
            print("Background worker: Refreshing Tor network data...")
            # Mark mode as background to suppress global overlay
            from database.connection import get_redis
            redis = await get_redis()
            if redis:
                try:
                    await redis.set("tor:refresh:mode", "background")
                except Exception:
                    pass
            await collector.collect_all()
            await collector.cache_consensus()
            
            # Clear relay map cache after refresh
            from database.connection import redis_client
            if redis_client:
                try:
                    # Clear all relay_map variants
                    try:
                        cursor = 0
                        while True:
                            cursor, keys = await redis_client.scan(cursor=cursor, match="tor:relay_map*")
                            if keys:
                                await redis_client.delete(*keys)
                            if cursor == 0:
                                break
                    except Exception:
                        await redis_client.delete("tor:relay_map")
                except:
                    pass
            
            print("Background worker: Tor data refresh complete")
        except Exception as e:
            print(f"Background worker: Error refreshing Tor data: {e}")
        finally:
            if redis:
                try:
                    await redis.delete("tor:refresh:mode")
                except Exception:
                    pass
        
        # Wait for next refresh (default: 1 hour = 3600 seconds)
        await asyncio.sleep(settings.TOR_REFRESH_INTERVAL)

