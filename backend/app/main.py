"""FastAPI entry point with strict security headers and 08:00 AM EST digest scheduler."""

from contextlib import asynccontextmanager
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes.auth import router as auth_router
from app.api.routes.cti import router as cti_router
from app.api.routes.deception import router as deception_router
from app.api.routes.egress import router as egress_router
from app.api.routes.health import router as health_router
from app.api.routes.seo import router as seo_router
from app.api.routes.soc import router as soc_router
from app.api.routes.vapt import router as vapt_router
from app.core.config import get_settings
from app.db.database import AsyncSessionLocal, init_db
from app.services.auth_service import seed_default_users

scheduler = AsyncIOScheduler(timezone="America/New_York")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    async with AsyncSessionLocal() as db:
        await seed_default_users(db)
    if not scheduler.running:
        scheduler.start()
    yield
    if scheduler.running:
        scheduler.shutdown(wait=False)


settings = get_settings()
app = FastAPI(
    title="Horizon 360° Cyber Protection & NY CTI API",
    version="1.0.0",
    docs_url="/api/docs" if settings.app_env == "development" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(health_router)
app.include_router(auth_router)
app.include_router(cti_router)
app.include_router(soc_router)
app.include_router(vapt_router)
app.include_router(deception_router)
app.include_router(egress_router)
app.include_router(seo_router)
