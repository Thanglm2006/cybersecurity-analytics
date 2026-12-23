from __future__ import annotations

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field

from backend.app.core.fuzzy import ATTACK_CATEGORY_SEVERITY, evaluate_fuzzy_response

router = APIRouter(prefix="/api/v1/response/fuzzy", tags=["fuzzy-response"])


class FuzzySimulateRequest(BaseModel):
    attack_cat: str = Field(default="Exploits", min_length=1, max_length=40)
    attack_count: int = Field(default=250, ge=1, le=5_000_000)
    asset_weight: float = Field(default=1.0, ge=0.5, le=5.0)
    severity_override: float | None = Field(default=None, ge=1.0, le=4.0)


@router.get("/categories")
async def fuzzy_categories():
    return [
        {"attack_cat": cat, "base_severity": sev}
        for cat, sev in sorted(ATTACK_CATEGORY_SEVERITY.items(), key=lambda kv: kv[1], reverse=True)
        if cat != "Unknown"
    ]


@router.post("/simulate")
async def fuzzy_simulate(payload: FuzzySimulateRequest):
    return evaluate_fuzzy_response(
        attack_cat=payload.attack_cat,
        attack_count=payload.attack_count,
        asset_weight=payload.asset_weight,
        severity_override=payload.severity_override,
    )


@router.get("/live")
async def fuzzy_live(
    request: Request,
    capture_session: int | None = Query(default=None, ge=1, le=2),
    asset_weight: float = Query(default=1.0, ge=0.5, le=5.0),
):
    repo = request.app.state.repository
    if not hasattr(repo, "_fetch"):
        rows = [
            {"attack_cat": "Generic", "attack_count": 215481},
            {"attack_cat": "Exploits", "attack_count": 44525},
            {"attack_cat": "Fuzzers", "attack_count": 24246},
            {"attack_cat": "DoS", "attack_count": 16353},
            {"attack_cat": "Reconnaissance", "attack_count": 13987},
            {"attack_cat": "Analysis", "attack_count": 2677},
            {"attack_cat": "Backdoors", "attack_count": 2329},
            {"attack_cat": "Shellcode", "attack_count": 1511},
            {"attack_cat": "Worms", "attack_count": 174},
        ]
    else:
        clauses = ["is_attack = TRUE"]
        params = []
        if capture_session is not None:
            clauses.append("capture_session = %s")
            params.append(capture_session)
        where = " AND ".join(clauses)
        rows = await repo._fetch(
            f"""
            SELECT attack_cat, sum(flows)::bigint AS attack_count
            FROM mart.mv_flow_hourly
            WHERE {where}
            GROUP BY attack_cat
            ORDER BY attack_count DESC
            """,
            params,
        )

    items = [
        evaluate_fuzzy_response(
            attack_cat=str(r["attack_cat"]),
            attack_count=int(r["attack_count"]),
            asset_weight=asset_weight,
        )
        for r in rows
    ]
    items.sort(key=lambda item: (item["crisp_score"], item["attack_count"]), reverse=True)
    return {
        "capture_session": capture_session,
        "asset_weight": asset_weight,
        "items": items,
    }
