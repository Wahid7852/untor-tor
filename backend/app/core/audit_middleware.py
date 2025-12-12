"""
Audit logging middleware
"""
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from datetime import datetime
from typing import Callable
import json


class AuditMiddleware(BaseHTTPMiddleware):
    """Middleware to log all API requests"""
    
    async def dispatch(self, request: Request, call_next: Callable):
        # Skip audit for health checks and static files
        if request.url.path in ["/health", "/docs", "/redoc", "/openapi.json"]:
            return await call_next(request)
        
        # Get user info if authenticated
        user_id = None
        username = "anonymous"
        if hasattr(request.state, "user"):
            user_id = request.state.user.id
            username = request.state.user.username
        
        # Log request
        start_time = datetime.utcnow()
        
        # Process request
        response = await call_next(request)
        
        # Calculate duration
        duration = (datetime.utcnow() - start_time).total_seconds()
        
        # Log to database (lazy import to ensure AsyncSessionLocal is initialized)
        try:
            from database.connection import AsyncSessionLocal
            from database.models import AuditLog
            
            # Check if AsyncSessionLocal is initialized
            if AsyncSessionLocal is None:
                # Database not initialized yet, skip audit logging
                return response
            
            async with AsyncSessionLocal() as db:
                audit_log = AuditLog(
                    user_id=user_id,
                    username=username,
                    endpoint=request.url.path,
                    method=request.method,
                    status_code=response.status_code,
                    ip_address=request.client.host if request.client else None,
                    user_agent=request.headers.get("user-agent"),
                    duration=duration,
                    timestamp=start_time
                )
                db.add(audit_log)
                await db.commit()
        except Exception as e:
            # Silently fail audit logging to not break the request
            # Log error in debug mode if needed
            pass
        
        return response

