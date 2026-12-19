from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.analyzers.risk import SEV_ORDER
from app.core.config import DEMO_EMAIL, settings
from app.core.db import get_db
from app.core.security import current_user
from app.models import Assessment, AuditLog, Finding, Target, User

router = APIRouter(tags=["dashboard"])
STATUSES = ["queued", "running", "completed", "failed", "blocked"]


@router.get("/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "email": user.email, "role": user.role,
            "demo": settings.demo_mode and user.email == DEMO_EMAIL}


@router.get("/dashboard/summary")
def summary(user: User = Depends(current_user), db: Session = Depends(get_db)):
    targets = db.scalar(select(func.count()).select_from(Target).where(Target.owner_id == user.id))
    st = dict(db.execute(select(Assessment.status, func.count()).where(Assessment.owner_id == user.id)
                         .group_by(Assessment.status)).all())
    sev = dict(db.execute(select(Finding.severity, func.count())
                          .join(Assessment, Assessment.id == Finding.assessment_id)
                          .where(Assessment.owner_id == user.id).group_by(Finding.severity)).all())
    recent = db.execute(select(Assessment, Target.value).join(Target, Target.id == Assessment.target_id)
                        .where(Assessment.owner_id == user.id).order_by(Assessment.id.desc()).limit(5)).all()
    return {
        "targets": targets,
        "assessments": {s: st.get(s, 0) for s in STATUSES},
        "findings": {s: sev.get(s, 0) for s in SEV_ORDER},
        "recent": [{"id": a.id, "target": v, "status": a.status, "created_at": a.created_at} for a, v in recent],
    }


@router.get("/audit")
def audit(limit: int = Query(50, ge=1, le=200), user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).where(AuditLog.user_id == user.id)
                      .order_by(AuditLog.id.desc()).limit(limit)).all()
    return [{"action": r.action, "detail": r.detail, "ts": r.ts} for r in rows]
