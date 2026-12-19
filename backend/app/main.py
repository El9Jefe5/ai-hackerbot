from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import assessments, auth, dashboard, targets
from app.core.config import settings
from app.core.db import Base, SessionLocal, engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)  # adds new tables only; Alembic arrives with the first column change
    if settings.demo_mode:
        from app.demo import seed_demo
        with SessionLocal() as db:
            seed_demo(db)
    yield


app = FastAPI(title="AI HackerBot API", version="0.4.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):  # Swagger UI needs its CDN assets
        resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


app.include_router(auth.router)
app.include_router(targets.router)
app.include_router(assessments.router)
app.include_router(dashboard.router)


@app.get("/health")
def health():
    return {"status": "ok"}
