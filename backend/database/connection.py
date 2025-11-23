"""
Database connection management
"""
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base
from config.settings import settings
import asyncpg
import redis.asyncio as redis
import asyncio

# SQLAlchemy setup
engine = create_async_engine(
    settings.DATABASE_URL.replace("postgresql://", "postgresql+asyncpg://"),
    echo=settings.DEBUG,
    future=True,
    pool_pre_ping=True,  # Verify connections before using
    pool_size=10,
    max_overflow=20,
    connect_args={
        "command_timeout": 300,  # 5 minutes for long operations
        "server_settings": {
            "statement_timeout": "300000"  # 5 minutes in milliseconds
        }
    }
)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False
)

Base = declarative_base()

# Redis connection
redis_client: redis.Redis = None


async def init_db():
    """Initialize database connections"""
    global redis_client
    
    # Create tables
    from database.models import Flow, Relay, AnalysisResult, GuardEstimate
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    # Initialize Redis (optional - system works without it)
    redis_client = None
    
    # Check if Redis URL is set (from .env or default)
    redis_url = settings.REDIS_URL.strip() if settings.REDIS_URL else ""
    default_redis_url = "redis://localhost:6379/0"
    
    # Only try to connect if Redis URL is explicitly set (not default) or if we want to try default
    # For now, suppress warnings for default localhost URL since Redis is optional
    if redis_url and redis_url != default_redis_url:
        # Custom Redis URL (e.g., Upstash, Redis Cloud) - try to connect
        try:
            # Upstash and Redis Cloud require SSL/TLS
            # Check if URL uses rediss:// (TLS) or if it's an Upstash/Redis Cloud URL
            requires_ssl = redis_url.startswith("rediss://") or "upstash.io" in redis_url or "redis.cloud" in redis_url
            
            # If URL uses redis:// but is Upstash, convert to rediss://
            if requires_ssl and redis_url.startswith("redis://"):
                redis_url = redis_url.replace("redis://", "rediss://", 1)
            
            # redis.asyncio automatically handles SSL when using rediss:// URL scheme
            # No need to pass ssl parameters - the URL scheme handles it
            redis_client = await redis.from_url(
                redis_url, 
                decode_responses=True, 
                socket_connect_timeout=5
            )
            await asyncio.wait_for(redis_client.ping(), timeout=5.0)
            pass
        except asyncio.TimeoutError:
            pass
            redis_client = None
        except Exception as e:
            error_msg = str(e)
            # Don't show full URL in error (contains password)
            if "upstash.io" in redis_url:
                pass
            else:
                pass
            redis_client = None
    else:
        # Default localhost Redis - try silently, don't warn if it fails
        try:
            redis_client = await redis.from_url(default_redis_url, decode_responses=True, socket_connect_timeout=1)
            await asyncio.wait_for(redis_client.ping(), timeout=1.0)
            print("✓ Database and Redis initialized")
        except:
            # Redis not available - silently continue (it's optional)
            redis_client = None
            print("✓ Database initialized (Redis optional, not connected)")


async def close_db():
    """Close database connections"""
    global redis_client
    await engine.dispose()
    if redis_client:
        try:
            await redis_client.close()
        except:
            pass
    print("Database connections closed")


async def get_db():
    """Dependency for getting database session"""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def get_redis():
    """Dependency for getting Redis client"""
    return redis_client

