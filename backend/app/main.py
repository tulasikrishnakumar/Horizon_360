"""FastAPI entry point with strict security headers and 08:00 AM EST digest scheduler."""

from contextlib import asynccontextmanager
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes.auth import router as auth_router
from app.api.routes.cti import list_threats, router as cti_router
from app.api.routes.health import router as health_router
from app.api.routes.soc import router as soc_router
from app.core.config import get_settings
from app.db.database import AsyncSessionLocal, init_db
from app.db.models import EmailLogModel
from app.models.cti import ReportCadence
from app.services.alert_dispatcher import (
    build_cadence_report,
    seed_default_email_logs,
    send_scheduled_report,
)
from app.services.auth_service import seed_default_users
from app.services.lookalike_monitor import check_lookalike_domains
from app.services.scraper_engine import run_cti_scan

scheduler = AsyncIOScheduler(timezone="America/New_York")


async def _run_scheduled_m1_report(cadence: ReportCadence) -> None:
    threats = await list_threats()
    lookalikes = check_lookalike_domains()
    report = build_cadence_report(cadence, threats, lookalikes)
    sent = send_scheduled_report(report)
    async with AsyncSessionLocal() as db:
        db.add(
            EmailLogModel(
                cadence=cadence.value,
                sender_email=report.sender_email,
                recipient_email=report.recipient_email,
                subject=report.subject,
                delivery_status="sent_smtp" if sent else "compiled_dry_run",
                html_body=report.html_body,
                text_body=report.text_body,
            )
        )
        await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    await init_db()
    async with AsyncSessionLocal() as db:
        await seed_default_users(db)
        seed_threats = await run_cti_scan(include_live_feeds=False)
        seed_lookalikes = check_lookalike_domains()
        await seed_default_email_logs(db, seed_threats, seed_lookalikes)
    if not scheduler.running:
        hour = settings.digest_schedule_hour_est
        minute = settings.digest_schedule_minute_est
        scheduler.add_job(_run_scheduled_m1_report, "cron", args=[ReportCadence.DAILY], hour=hour, minute=minute, id="m1_daily", replace_existing=True)
        scheduler.add_job(_run_scheduled_m1_report, "cron", args=[ReportCadence.WEEKLY], day_of_week="mon", hour=hour, minute=minute, id="m1_weekly", replace_existing=True)
        scheduler.add_job(_run_scheduled_m1_report, "cron", args=[ReportCadence.FIFTEEN_DAY], day="1,16", hour=hour, minute=minute, id="m1_15day", replace_existing=True)
        scheduler.add_job(_run_scheduled_m1_report, "cron", args=[ReportCadence.MONTHLY], day="1", hour=hour, minute=minute, id="m1_monthly", replace_existing=True)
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
