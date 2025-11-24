"""
System setup and health check utility
Checks if all dependencies and configurations are correct
"""
import asyncio
import sys
import os
from pathlib import Path


def check_python_version():
    """Check Python version"""
    if sys.version_info < (3, 9):
        print("✗ Python 3.9+ required")
        return False
    print(f"✓ Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    return True


def check_dependencies():
    """Check if required packages are installed"""
    required_packages = [
        'fastapi', 'uvicorn', 'sqlalchemy', 'asyncpg', 'scapy',
        'scikit-learn', 'numpy', 'pandas', 'scipy', 'aiohttp'
    ]
    
    missing = []
    for package in required_packages:
        try:
            __import__(package.replace('-', '_'))
            print(f"✓ {package}")
        except ImportError:
            print(f"✗ {package} - MISSING")
            missing.append(package)
    
    return len(missing) == 0


def check_directories():
    """Check if required directories exist"""
    base_dir = Path(__file__).parent.parent
    required_dirs = [
        'uploads',
        'models'
    ]
    
    all_exist = True
    for dir_name in required_dirs:
        dir_path = base_dir / dir_name
        if not dir_path.exists():
            print(f"✗ Directory {dir_name} does not exist - creating...")
            dir_path.mkdir(exist_ok=True)
            print(f"✓ Created {dir_name}")
        else:
            print(f"✓ Directory {dir_name} exists")
    
    return all_exist


async def check_database():
    """Check database connection"""
    try:
        from database.connection import engine, AsyncSessionLocal
        from sqlalchemy import text
        
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        print("✓ Database connection successful")
        return True
    except Exception as e:
        print(f"✗ Database connection failed: {e}")
        print("  Make sure DATABASE_URL is set correctly in .env file")
        return False


async def check_redis():
    """Check Redis connection (optional)"""
    try:
        from database.connection import redis_client
        if redis_client:
            await redis_client.ping()
            print("✓ Redis connection successful")
            return True
        else:
            print("  Redis not configured (optional)")
            return True
    except Exception as e:
        print(f"  Redis not available (optional): {e}")
        return True  # Redis is optional


async def run_all_checks():
    """Run all setup checks"""
    print("=" * 60)
    print("System Setup Check")
    print("=" * 60)
    
    print("\n1. Python Version:")
    python_ok = check_python_version()
    
    print("\n2. Dependencies:")
    deps_ok = check_dependencies()
    
    print("\n3. Directories:")
    dirs_ok = check_directories()
    
    print("\n4. Database:")
    db_ok = await check_database()
    
    print("\n5. Redis (optional):")
    redis_ok = await check_redis()
    
    print("\n" + "=" * 60)
    if python_ok and deps_ok and dirs_ok and db_ok:
        print("✓ All checks passed! System is ready.")
        print("=" * 60)
        return True
    else:
        print("✗ Some checks failed. Please fix the issues above.")
        print("=" * 60)
        return False


if __name__ == "__main__":
    asyncio.run(run_all_checks())

