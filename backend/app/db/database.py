"""Async SQLAlchemy engine & session factory (PostgreSQL in prod, SQLite fallback in dev)."""

from collections.abc import AsyncGenerator
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


_settings = get_settings()
engine = create_async_engine(_settings.database_url, echo=False, future=True)
AsyncSessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        yield session


async def init_db() -> None:
    """Creates database tables if they do not exist and ensures email_logs columns exist."""
    from sqlalchemy import text
    from app.db import models  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        for col_sql in (
            "ALTER TABLE email_logs ADD COLUMN html_body TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE email_logs ADD COLUMN text_body TEXT NOT NULL DEFAULT ''",
        ):
            try:
                await conn.execute(text(col_sql))
            except Exception:
                pass
