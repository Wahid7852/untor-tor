from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base
from config.settings import settings
import redis.asyncio as redis
import asyncio
import logging
from urllib.parse import urlparse, quote
import os
from pathlib import Path
from sqlalchemy import text
engine = None
AsyncSessionLocal = None
Base = declarative_base()
from typing import Optional
redis_client: Optional[redis.Redis] = None
logger = logging.getLogger(__name__)

async def init_db():
    global redis_client, engine, AsyncSessionLocal
    db_url = settings.DATABASE_URL.strip() if settings.DATABASE_URL else ''
    parsed = urlparse(db_url)
    if parsed.scheme.startswith('postgres'):
        pg_url = db_url.replace('postgresql://', 'postgresql+asyncpg://')
        engine = create_async_engine(pg_url, echo=getattr(settings, 'SQL_ECHO', False), future=True, pool_pre_ping=True, pool_size=10, max_overflow=20, connect_args={'command_timeout': 300, 'server_settings': {'statement_timeout': '300000'}})
    elif parsed.scheme.startswith('sqlite') or not db_url:
        if not db_url:
            db_file = Path('tor_analysis.db').absolute()
            db_file.parent.mkdir(parents=True, exist_ok=True)
            db_url = f'sqlite+aiosqlite:///{db_file}'
        elif ':///' in db_url:
            path_part = db_url.split(':///', 1)[1]
            if not os.path.isabs(path_part):
                db_file = Path(path_part).absolute()
                db_file.parent.mkdir(parents=True, exist_ok=True)
                db_url = f'sqlite+aiosqlite:///{db_file}'
        engine = create_async_engine(db_url, echo=getattr(settings, 'SQL_ECHO', False), future=True, connect_args={'timeout': 30})
    else:
        engine = create_async_engine(db_url, echo=getattr(settings, 'SQL_ECHO', False), future=True)
    AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    from database.models import Flow, Relay, AnalysisResult, GuardEstimate
    try:
        async with engine.begin() as conn:
            if urlparse(db_url).scheme.startswith('sqlite'):
                try:
                    await conn.execute(text('PRAGMA journal_mode=WAL'))
                    await conn.execute(text('PRAGMA synchronous=NORMAL'))
                    await conn.execute(text('PRAGMA foreign_keys=ON'))
                except Exception:
                    pass
            await conn.run_sync(Base.metadata.create_all)
    except Exception:
        db_file = Path('tor_analysis.db').absolute()
        db_file.parent.mkdir(parents=True, exist_ok=True)
        db_url = f'sqlite+aiosqlite:///{db_file}'
        engine = create_async_engine(db_url, echo=getattr(settings, 'SQL_ECHO', False), future=True, connect_args={'timeout': 30})
        AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with engine.begin() as conn:
            try:
                await conn.execute(text('PRAGMA journal_mode=WAL'))
                await conn.execute(text('PRAGMA synchronous=NORMAL'))
                await conn.execute(text('PRAGMA foreign_keys=ON'))
            except Exception:
                pass
            await conn.run_sync(Base.metadata.create_all)
    redis_client = None
    redis_url = settings.REDIS_URL.strip() if settings.REDIS_URL else ''
    if (not redis_url or redis_url == 'redis://localhost:6379/0') and getattr(settings, 'UPSTASH_REDIS_REST_URL', '') and getattr(settings, 'UPSTASH_REDIS_REST_TOKEN', ''):
        try:
            rest = settings.UPSTASH_REDIS_REST_URL.strip()
            parsed_rest = urlparse(rest)
            host = parsed_rest.hostname or rest.replace('https://', '').replace('http://', '').split('/')[0]
            token = quote(settings.UPSTASH_REDIS_REST_TOKEN.strip(), safe='')
            redis_url = f'rediss://default:{token}@{host}:6379'
        except Exception:
            pass
    default_redis_url = 'redis://localhost:6379/0'
    if redis_url and redis_url != default_redis_url:
        try:
            requires_ssl = redis_url.startswith('rediss://') or 'upstash.io' in redis_url or 'redis.cloud' in redis_url
            if requires_ssl and redis_url.startswith('redis://'):
                redis_url = redis_url.replace('redis://', 'rediss://', 1)
            redis_client = await redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=5)
            await asyncio.wait_for(redis_client.ping(), timeout=5.0)
            pass
        except asyncio.TimeoutError:
            pass
            redis_client = None
        except Exception as e:
            error_msg = str(e)
            if 'upstash.io' in redis_url:
                pass
            else:
                pass
            redis_client = None
    else:
        try:
            redis_client = await redis.from_url(default_redis_url, decode_responses=True, socket_connect_timeout=1)
            await asyncio.wait_for(redis_client.ping(), timeout=1.0)
            logger.info('Database and Redis initialized')
        except Exception:
            redis_client = None
            logger.info('Database initialized (Redis optional, not connected)')

async def close_db():
    global redis_client, engine
    if engine:
        await engine.dispose()
    if redis_client:
        try:
            await redis_client.close()
        except Exception:
            pass
    logger.info('Database connections closed')

async def get_db():
    if AsyncSessionLocal is None:
        raise RuntimeError('Database not initialized. Please wait for the application to start.')
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()

async def get_redis():
    return redis_client
