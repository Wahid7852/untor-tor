from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from contextlib import asynccontextmanager
import uvicorn
import asyncio
import os

from config.settings import settings
from database.connection import init_db, close_db
from services.tor_collector import TorCollector
from workers.tor_refresh_worker import start_tor_refresh_worker
from app.core.audit_middleware import AuditMiddleware
from app.api.v1.endpoints import auth, sessions
from api.routes import router
import logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    # Startup
    await init_db()
    
    # Create default admin user if not exists
    from database.connection import AsyncSessionLocal
    from database.models import User
    from sqlalchemy import select
    from app.core.security import get_password_hash
    
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(User).where(User.username == "admin"))
        admin = result.scalar_one_or_none()
        if not admin:
            admin = User(
                username="admin",
                email="admin@example.com",
                hashed_password=get_password_hash("admin123"),
                full_name="Administrator",
                role="administrator"
            )
            db.add(admin)
            await db.commit()
    
    # Start background workers for periodic refreshes (silent mode)
    if settings.ENABLE_BACKGROUND_REFRESH:
        asyncio.create_task(start_tor_refresh_worker())
    
    async def initial_refresh_and_warmup():
        collector = TorCollector()
        await collector.collect_all()
        try:
            await collector.cache_consensus()
        except Exception:
            pass
        try:
            from database.connection import AsyncSessionLocal, get_redis
            from sqlalchemy import select
            from database.models import Relay
            import json
            redis = await get_redis()
            async with AsyncSessionLocal() as db:
                exits_result = await db.execute(
                    select(Relay).where(
                        Relay.is_exit == True,
                        Relay.is_valid == True
                    ).limit(100)
                )
                exits = list(exits_result.scalars().all())
                if exits and redis:
                    exit_ids = [e.id for e in exits]
                    exit_data = [{
                        'id': e.id,
                        'first_seen': e.first_seen.isoformat() if e.first_seen else None,
                        'last_seen': e.last_seen.isoformat() if e.last_seen else None
                    } for e in exits]
                    await redis.setex("tor:relays:all_exits_list", 1800, json.dumps(exit_ids))
                    await redis.setex("tor:relays:all_exits", 1800, json.dumps(exit_data))
                guards_result = await db.execute(
                    select(Relay).where(
                        Relay.is_guard == True,
                        Relay.is_valid == True
                    ).limit(100)
                )
                guards = list(guards_result.scalars().all())
                if guards and redis:
                    guard_ids = [g.id for g in guards]
                    await redis.setex("tor:relays:guards", 1800, json.dumps(guard_ids))
                    await redis.setex("tor:relays:guards_full", 1800, json.dumps(guard_ids))
                middles_result = await db.execute(
                    select(Relay).where(
                        Relay.is_middle == True,
                        Relay.is_valid == True
                    ).limit(100)
                )
                middles = list(middles_result.scalars().all())
                if middles and redis:
                    middle_ids = [m.id for m in middles]
                    await redis.setex("tor:relays:middles", 1800, json.dumps(middle_ids))
        except Exception:
            pass
    asyncio.create_task(initial_refresh_and_warmup())
    
    yield
    
    # Shutdown
    await close_db()


app = FastAPI(
    title="Tor Traffic Analysis System",
    description="Analytical system to trace Tor network users by correlating activity patterns",
    version="1.0.0",
    lifespan=lifespan
)

# Reduce logger verbosity
logging.getLogger("uvicorn").setLevel(logging.WARNING)
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
logging.getLogger("sqlalchemy").setLevel(logging.WARNING)
logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Audit middleware
app.add_middleware(AuditMiddleware)
app.add_middleware(GZipMiddleware, minimum_size=256)

# Include routers
app.include_router(auth.router, prefix="/api/v1/auth", tags=["authentication"])
app.include_router(sessions.router, prefix="/api/v1/sessions", tags=["sessions"])
app.include_router(router, prefix="/api/v1")

# Mount static files for uploads directory
uploads_path = os.path.abspath(settings.UPLOAD_DIR)
# Ensure uploads directory exists
os.makedirs(uploads_path, exist_ok=True)
app.mount("/uploads", StaticFiles(directory=uploads_path), name="uploads")


@app.get("/")
async def root():
    return {"message": "Tor Traffic Analysis System API", "version": "1.0.0"}


@app.get("/health")
async def health_check():
    return {"status": "healthy"}


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        limit_concurrency=100,
        limit_max_requests=1000,
        timeout_keep_alive=30
    )

