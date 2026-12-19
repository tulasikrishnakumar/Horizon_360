"""API routes for Module 6: Website SEO Schema & Reputation Management."""

from fastapi import APIRouter, Depends, HTTPException, status
from app.core.security import verify_internal_api_key
from app.models.seo import SEODefect, SEOOverview
from app.services.seo_engine import get_seo_overview, resolve_seo_defect

router = APIRouter(prefix="/api/v1/seo", tags=["Module 6 - SEO & Reputation"])


@router.get("/overview", response_model=SEOOverview)
async def seo_overview() -> SEOOverview:
    return get_seo_overview()


@router.post("/defects/{defect_id}/resolve", response_model=SEODefect, dependencies=[Depends(verify_internal_api_key)])
async def mark_defect_resolved(defect_id: str) -> SEODefect:
    defect = resolve_seo_defect(defect_id)
    if not defect:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SEO defect not found")
    return defect
