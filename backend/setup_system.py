import asyncio
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

async def setup_system():
    print('=' * 60)
    print('Tor Analysis System - Complete Setup')
    print('=' * 60)
    print('\n[Step 1/4] Running health checks...')
    from utils.setup_check import run_all_checks
    health_ok = await run_all_checks()
    if not health_ok:
        print('\n⚠ Warning: Some health checks failed, but continuing...')
    print('\n[Step 2/4] Initializing database...')
    try:
        from init_db import initialize_database
        await initialize_database()
        print('✓ Database initialized')
    except Exception as e:
        print(f'✗ Database initialization error: {e}')
        return False
    print('\n[Step 3/4] Running migrations...')
    try:
        from database.migrations import run_all_migrations
        await run_all_migrations()
        print('✓ Migrations completed')
    except Exception as e:
        print(f'⚠ Migration warning (may be normal): {e}')
    print('\n[Step 4/4] Collecting initial Tor network data...')
    try:
        from services.tor_collector import TorCollector
        collector = TorCollector()
        await collector.collect_all()
        print('✓ Tor data collected')
    except Exception as e:
        print(f'⚠ Tor data collection warning: {e}')
    print('\n' + '=' * 60)
    print('✓ System setup complete!')
    print('=' * 60)
    print('\nNext steps:')
    print('1. Start the backend: python main.py')
    print('2. Start the frontend: cd frontend && npm run dev')
    print('3. Access the dashboard at http://localhost:5173')
    print('=' * 60)
    return True
if __name__ == '__main__':
    asyncio.run(setup_system())
