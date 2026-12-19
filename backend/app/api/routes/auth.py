"""Authentication, User Management & HIPAA Audit Log routes."""

from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.database import get_db
from app.db.models import AuditLogModel, UserModel
from app.services.auth_service import (
    VALID_ROLES,
    AuthenticatedUser,
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Auth & RBAC"])


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: AuthenticatedUser


class CreateUserRequest(BaseModel):
    email: EmailStr
    full_name: str
    role: str
    password: str


class AuditLogEntry(BaseModel):
    id: int
    actor_email: str
    actor_role: str
    action: str
    target: str
    detail: str
    timestamp: datetime


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, db: AsyncSession = Depends(get_db)) -> LoginResponse:
    result = await db.execute(select(UserModel).where(UserModel.email == payload.email.lower()))
    user = result.scalar_one_or_none()
    if not user or not user.is_active or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    token = create_access_token(user)
    await record_audit_log(db, user.email, user.role, "LOGIN", "360-soc-portal", "JWT issued")
    return LoginResponse(
        access_token=token,
        user=AuthenticatedUser(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=user.role,
        ),
    )


@router.get("/me", response_model=AuthenticatedUser)
async def get_me(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
    return user


@router.post("/users", response_model=AuthenticatedUser, dependencies=[Depends(require_roles("admin"))])
async def create_user(
    payload: CreateUserRequest,
    actor: AuthenticatedUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> AuthenticatedUser:
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role")

    existing = (
        await db.execute(select(UserModel).where(UserModel.email == payload.email.lower()))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")

    user = UserModel(
        email=payload.email.lower(),
        full_name=payload.full_name,
        role=payload.role,
        hashed_password=hash_password(payload.password),
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    await record_audit_log(db, actor.email, actor.role, "CREATE_USER", user.email, f"role={user.role}")
    return AuthenticatedUser(id=user.id, email=user.email, full_name=user.full_name, role=user.role)


@router.get("/audit-logs", response_model=list[AuditLogEntry], dependencies=[Depends(require_roles("admin", "soc_analyst"))])
async def list_audit_logs(db: AsyncSession = Depends(get_db)) -> list[AuditLogEntry]:
    rows = (await db.execute(select(AuditLogModel).order_by(desc(AuditLogModel.id)).limit(50))).scalars().all()
    return [
        AuditLogEntry(
            id=r.id,
            actor_email=r.actor_email,
            actor_role=r.actor_role,
            action=r.action,
            target=r.target,
            detail=r.detail,
            timestamp=r.timestamp,
        )
        for r in rows
    ]
