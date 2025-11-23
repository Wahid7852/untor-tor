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
            await collector.collect_all()
            await collector.cache_consensus()
            
            # Clear relay map cache after refresh
            from database.connection import redis_client
            if redis_client:
                try:
                    await redis_client.delete("tor:relay_map")
                except:
                    pass
            
            print("Background worker: Tor data refresh complete")
        except Exception as e:
            print(f"Background worker: Error refreshing Tor data: {e}")
        
        # Wait for next refresh (default: 1 hour = 3600 seconds)
        await asyncio.sleep(settings.TOR_REFRESH_INTERVAL)

