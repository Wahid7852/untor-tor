from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from datetime import datetime
from typing import Callable

class AuditMiddleware(BaseHTTPMiddleware):

    async def dispatch(self, request: Request, call_next: Callable):
        if request.url.path in ['/health', '/docs', '/redoc', '/openapi.json']:
            return await call_next(request)
        user_id = None
        username = 'anonymous'
        if hasattr(request.state, 'user'):
            user_id = request.state.user.id
            username = request.state.user.username
        start_time = datetime.utcnow()
        response = await call_next(request)
        duration = (datetime.utcnow() - start_time).total_seconds()
        try:
            from database.connection import AsyncSessionLocal
            from database.models import AuditLog
            if AsyncSessionLocal is None:
                return response
            async with AsyncSessionLocal() as db:
                audit_log = AuditLog(user_id=user_id, username=username, endpoint=request.url.path, method=request.method, status_code=response.status_code, ip_address=request.client.host if request.client else None, user_agent=request.headers.get('user-agent'), duration=duration, timestamp=start_time)
                db.add(audit_log)
                await db.commit()
        except Exception as e:
            pass
        return response
