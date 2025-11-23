"""
Analysis session endpoints
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import List, Optional
from pydantic import BaseModel
from datetime import datetime

from database.connection import get_db
from database.models import AnalysisSession, User
from app.core.security import get_current_active_user

router = APIRouter()


class SessionCreate(BaseModel):
    name: str
    description: Optional[str] = None


class SessionResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    created_by: str
    status: str
    created_at: datetime
    updated_at: Optional[datetime]
    flow_count: int = 0
    result_count: int = 0

    class Config:
        from_attributes = True


@router.post("/", response_model=SessionResponse)
async def create_session(
    session_data: SessionCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Create a new analysis session"""
    session = AnalysisSession(
        name=session_data.name,
        description=session_data.description,
        created_by=current_user.id
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)
    
    return session


@router.get("/", response_model=List[SessionResponse])
async def list_sessions(
    skip: int = 0,
    limit: int = 100,
    status: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """List analysis sessions"""
    query = select(AnalysisSession)
    
    # Filter by status if provided
    if status:
        query = query.where(AnalysisSession.status == status)
    
    # Regular users can only see their own sessions
    if current_user.role != "administrator":
        query = query.where(AnalysisSession.created_by == current_user.id)
    
    query = query.offset(skip).limit(limit).order_by(AnalysisSession.created_at.desc())
    
    result = await db.execute(query)
    sessions = list(result.scalars().all())
    
    # Add counts
    for session in sessions:
        from database.models import Flow, AnalysisResult
        flow_count = await db.execute(
            select(func.count(Flow.id)).where(Flow.session_id == session.id)
        )
        result_count = await db.execute(
            select(func.count(AnalysisResult.id)).where(AnalysisResult.session_id == session.id)
        )
        session.flow_count = flow_count.scalar() or 0
        session.result_count = result_count.scalar() or 0
    
    return sessions


@router.get("/{session_id}", response_model=SessionResponse)
async def get_session(
    session_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_active_user)
):
    """Get session details"""
    result = await db.execute(
        select(AnalysisSession).where(AnalysisSession.id == session_id)
    )
    session = result.scalar_one_or_none()
    
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    # Check access
    if current_user.role != "administrator" and session.created_by != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    
    # Add counts
    from database.models import Flow, AnalysisResult
    flow_count = await db.execute(
        select(func.count(Flow.id)).where(Flow.session_id == session.id)
    )
    result_count = await db.execute(
        select(func.count(AnalysisResult.id)).where(AnalysisResult.session_id == session.id)
    )
    session.flow_count = flow_count.scalar() or 0
    session.result_count = result_count.scalar() or 0
    
    return session

