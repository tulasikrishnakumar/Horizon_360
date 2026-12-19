"""Authentication, PBKDF2 password hashing, JWT tokens, and RBAC dependencies."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import get_settings
from app.db.database import get_db
from app.db.models import AuditLogModel, UserModel

bearer_scheme = HTTPBearer(auto_error=False)

VALID_ROLES = {"admin", "soc_analyst", "client_exec"}


class AuthenticatedUser(BaseModel):
    id: int
    email: str
    full_name: str
    role: str


def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"{salt}${dk}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, dk_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(candidate, dk_hex)


def create_access_token(user: UserModel) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.api_secret_key, algorithm=settings.jwt_algorithm)


async def seed_default_users(db: AsyncSession) -> None:
    """Seeds initial Roblocksec & Horizon RBAC accounts if the users table is empty."""
    existing = (await db.execute(select(UserModel).limit(1))).scalar_one_or_none()
    if existing:
        return

    defaults = [
        UserModel(
            email="roshan@roblocksec.com",
            full_name="Kappala Roshan (Lead Admin)",
            role="admin",
            hashed_password=hash_password("Admin@Horizon360!"),
        ),
        UserModel(
            email="analyst@roblocksec.com",
            full_name="SOC Tier-2 Analyst",
            role="soc_analyst",
            hashed_password=hash_password("SocAnalyst@2026!"),
        ),
        UserModel(
            email="caesar@horizonfamilymedgroup.com",
            full_name="Caesar (Horizon Networking Lead)",
            role="client_exec",
            hashed_password=hash_password("ClientExec@2026!"),
        ),
    ]
    db.add_all(defaults)
    await db.commit()


async def record_audit_log(
    db: AsyncSession, actor_email: str, actor_role: str, action: str, target: str, detail: str = ""
) -> None:
    db.add(
        AuditLogModel(
            actor_email=actor_email,
            actor_role=actor_role,
            action=action,
            target=target,
            detail=detail,
        )
    )
    await db.commit()


async def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthenticatedUser:
    if not creds:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required (Bearer token missing)",
        )
    settings = get_settings()
    try:
        payload = jwt.decode(
            creds.credentials,
            settings.api_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
        return AuthenticatedUser(
            id=int(payload["sub"]),
            email=str(payload["email"]),
            full_name=str(payload["full_name"]),
            role=str(payload["role"]),
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )


def require_roles(*allowed_roles: str):
    """FastAPI dependency enforcing RBAC role membership."""
    async def _guard(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' lacks permission. Required: {', '.join(allowed_roles)}",
            )
        return user

    return _guard
