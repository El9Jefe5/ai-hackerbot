from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import DEMO_EMAIL, settings
from app.core.db import get_db
from app.core.ratelimit import rate_limit
from app.core.security import create_token, hash_password, verify_password
from app.models import AuditLog, User

router = APIRouter(prefix="/auth", tags=["auth"])


class Credentials(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=10, max_length=128)


@router.post("/register", status_code=201, dependencies=[Depends(rate_limit("register", 5, 3600))])
def register(body: Credentials, db: Session = Depends(get_db)):
    if settings.demo_mode:
        raise HTTPException(403, "Registration is disabled in demo mode")
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "Email already registered")
    user = User(email=email, password_hash=hash_password(body.password))  # always 'analyst'
    db.add(user)
    db.flush()
    db.add(AuditLog(user_id=user.id, action="user.register", detail=email))
    db.commit()
    return {"id": user.id, "email": user.email, "role": user.role}


@router.post("/login", dependencies=[Depends(rate_limit("login", 10, 60))])
def login(body: Credentials, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if not user or not verify_password(body.password, user.password_hash):
        db.add(AuditLog(action="auth.failed", detail=body.email.lower()))
        db.commit()
        raise HTTPException(401, "Invalid credentials")
    return {"access_token": create_token(user), "token_type": "bearer"}


@router.post("/demo", dependencies=[Depends(rate_limit("demo", 30, 60))])
def demo_session(db: Session = Depends(get_db)):
    """Passwordless entry to the read-only demo. Exists only when DEMO_MODE=true."""
    if not settings.demo_mode:
        raise HTTPException(404, "Not found")
    user = db.scalar(select(User).where(User.email == DEMO_EMAIL))
    if not user:
        raise HTTPException(503, "Demo data not seeded yet")
    db.add(AuditLog(user_id=user.id, action="auth.demo", detail="demo session issued"))
    db.commit()
    return {"access_token": create_token(user), "token_type": "bearer"}
