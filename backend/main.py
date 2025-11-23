from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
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
    
    # Start background workers for periodic refreshes (optional - uncomment if needed)
    # asyncio.create_task(start_tor_refresh_worker())
    
    # Initial Tor data collection on startup (force refresh for fresh data)
    print("Starting initial Tor data collection on startup...")
    collector = TorCollector()
    await collector.collect_all(force=True)
    print("Initial Tor data collection complete.")
    
    yield
    
    # Shutdown
    await close_db()


app = FastAPI(
    title="Tor Traffic Analysis System",
    description="Analytical system to trace Tor network users by correlating activity patterns",
    version="1.0.0",
    lifespan=lifespan
)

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

