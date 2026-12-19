"""Idempotent seeding of the read-only demo account and its synthetic, pre-analyzed assessments."""
import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import demo_data
from app.agents.pipeline import analyze_assessment
from app.core.config import DEMO_EMAIL
from app.core.security import hash_password
from app.models import Assessment, AuditLog, ScanResult, Target, User
from app.scanners import nmap
from app.worker import build_findings


def seed_demo(db: Session) -> bool:
    if db.scalar(select(User).where(User.email == DEMO_EMAIL)):
        return False
    now = datetime.now(timezone.utc)
    # Role 'viewer' is what makes the demo read-only (RBAC), and the password is random and discarded:
    # visitors enter through POST /auth/demo, never with credentials.
    user = User(email=DEMO_EMAIL, password_hash=hash_password(secrets.token_hex(16)), role="viewer")
    db.add(user)
    db.flush()
    completed = []
    for value, ip, ports in demo_data.SCENARIOS:
        t = Target(owner_id=user.id, value=value, kind="domain", verified=True)
        db.add(t)
        db.flush()
        a = Assessment(owner_id=user.id, target_id=t.id, profile="nmap_quick", status="completed",
                       started_at=now, finished_at=now)
        db.add(a)
        db.flush()
        raw = demo_data.xml(ip, ports)
        db.add(ScanResult(assessment_id=a.id, tool="nmap", raw=raw))
        found = nmap.parse_xml(raw)
        db.add_all(build_findings(a.id, found))
        for act, det in (("target.create", value), ("target.verify.lab", value),
                         ("assessment.create", f"id={a.id} target={value}"),
                         ("assessment.complete", f"id={a.id} findings={len(found)}")):
            db.add(AuditLog(user_id=user.id, action=act, detail=det))
        completed.append(a.id)
    value, reason = demo_data.BLOCKED
    t = Target(owner_id=user.id, value=value, kind="domain", verified=True)
    db.add(t)
    db.flush()
    b = Assessment(owner_id=user.id, target_id=t.id, profile="nmap_quick", status="blocked",
                   error=reason, started_at=now, finished_at=now)
    db.add(b)
    db.flush()
    db.add(AuditLog(user_id=user.id, action="scope.deny.runtime", detail=f"assessment={b.id} {reason}"))
    db.commit()
    for aid in completed:
        analyze_assessment(db, aid, llm=None)  # the real pipeline, rules-only: no key, no network
    return True
