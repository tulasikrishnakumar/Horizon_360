"""API routes for Module 3: Controlled VAPT Register."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from app.core.security import verify_internal_api_key
from app.models.vapt import CreateFindingRequest, FindingStatus, MaintenanceWindow, VAPTFinding
from app.services.vapt_engine import create_finding, list_findings, list_windows, update_finding_status

router = APIRouter(prefix="/api/v1/vapt", tags=["Module 3 - Controlled VAPT"])


class StatusUpdateRequest(BaseModel):
    status: FindingStatus


@router.get("/windows", response_model=list[MaintenanceWindow])
async def get_maintenance_windows() -> list[MaintenanceWindow]:
    return list_windows()


@router.get("/findings", response_model=list[VAPTFinding])
async def get_vapt_findings() -> list[VAPTFinding]:
    return list_findings()


@router.post("/findings", response_model=VAPTFinding, dependencies=[Depends(verify_internal_api_key)])
async def add_vapt_finding(payload: CreateFindingRequest) -> VAPTFinding:
    return create_finding(payload)


@router.post("/findings/{finding_id}/status", response_model=VAPTFinding, dependencies=[Depends(verify_internal_api_key)])
async def set_finding_status(finding_id: str, payload: StatusUpdateRequest) -> VAPTFinding:
    updated = update_finding_status(finding_id, payload.status)
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return updated
