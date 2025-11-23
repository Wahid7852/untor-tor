"""
Background worker for periodic Tor data refresh
"""
import asyncio
from config.settings import settings
from services.tor_collector import TorCollector


async def start_tor_refresh_worker():
    """Start background worker to refresh Tor data periodically"""
    collector = TorCollector()
    
    while True:
        try:
            print("Refreshing Tor network data...")
            await collector.collect_all()
            await collector.cache_consensus()
            print("Tor data refresh complete")
        except Exception as e:
            print(f"Error refreshing Tor data: {e}")
        
        # Wait for next refresh
        await asyncio.sleep(settings.TOR_REFRESH_INTERVAL)

