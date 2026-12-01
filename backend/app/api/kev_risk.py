"""Exploratory XGBoost API for 90-day CISA KEV listing."""

import logging
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import requests
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.collectors.epss_collector import fetch_epss
from app.collectors.nvd import NVDCollector
from app.services.risk_service import KEVRiskService


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/risk", tags=["Risk Prediction"])


class KEVRiskRequest(BaseModel):
    epss: float = Field(ge=0, le=1)
    percentile: float = Field(ge=0, le=1)
    age_days: float = Field(ge=0)


@lru_cache(maxsize=1)
def get_service() -> KEVRiskService:
    base = Path(__file__).resolve().parents[2]
    model_path = base / "models/kev_xgboost_exploratory.json"

    if not model_path.is_file():
        raise FileNotFoundError(
            f"Portable KEV XGBoost model not found: {model_path}"
        )

    return KEVRiskService(model_path)


@router.post("/kev-90d")
def predict_kev_risk(request: KEVRiskRequest):
    try:
        service = get_service()
        return service.predict(
            epss=request.epss,
            percentile=request.percentile,
            age_days=request.age_days,
        )
    except FileNotFoundError as exc:
        logger.exception("KEV model artifact unavailable")
        raise HTTPException(status_code=503, detail="KEV model unavailable") from exc


class KEVCVERequest(BaseModel):
    cve_id: str


@router.post("/kev-90d/by-cve")
def predict_kev_risk_by_cve(request: KEVCVERequest):
    cve_id = request.cve_id.strip().upper()

    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
        raise HTTPException(
            status_code=422,
            detail="Invalid CVE identifier",
        )

    try:
        collector = NVDCollector()
        with collector.session:
            nvd_records = collector.fetch_by_cve(cve_id)
        nvd_record = next(
            (item["cve"] for item in nvd_records if item["cve"]["id"].upper() == cve_id),
            None,
        )
        if nvd_record is None:
            raise HTTPException(status_code=404, detail="CVE not found in NVD")
        if str(nvd_record.get("vulnStatus", "")).lower() == "rejected":
            raise HTTPException(status_code=422, detail="NVD marks this CVE as rejected")
        epss_record = next(
            (item for item in fetch_epss([cve_id]) if item["cve"].upper() == cve_id),
            None,
        )
        if epss_record is None:
            raise HTTPException(status_code=404, detail="EPSS score unavailable for CVE")
    except requests.Timeout as exc:
        logger.warning("Vulnerability data lookup timed out for %s", cve_id, exc_info=True)
        raise HTTPException(status_code=504, detail="Vulnerability data service timed out") from exc
    except (requests.RequestException, AttributeError, KeyError, TypeError, ValueError) as exc:
        logger.warning("Vulnerability data lookup failed for %s", cve_id, exc_info=True)
        raise HTTPException(status_code=502, detail="External vulnerability data service unavailable") from exc

    try:
        published = datetime.fromisoformat(
            nvd_record["published"].replace("Z", "+00:00")
        )
        if published.tzinfo is None:
            published = published.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        age_days = (now - published).total_seconds() / 86400

        if age_days < 0:
            raise ValueError("Publication date is in the future")

        epss = float(epss_record["epss"])
        percentile = float(epss_record["percentile"])

        service = get_service()
        prediction = service.predict(
            epss=epss,
            percentile=percentile,
            age_days=age_days,
        )

    except FileNotFoundError as exc:
        logger.exception("KEV model artifact unavailable")
        raise HTTPException(status_code=503, detail="KEV model unavailable") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        logger.warning("Invalid vulnerability features for %s", cve_id, exc_info=True)
        raise HTTPException(
            status_code=502,
            detail="Invalid vulnerability feature data",
        ) from exc

    return {
        "cve_id": cve_id,
        "epss": epss,
        "epss_percentile": percentile,
        "epss_date": epss_record.get("date"),
        "nvd_published": published.isoformat(),
        "age_days": round(age_days, 2),
        "features_as_of": now.isoformat(),
        **prediction,
    }
