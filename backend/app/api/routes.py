from fastapi import APIRouter, Depends
from pydantic import IPvAnyAddress

from backend.app.api.deps import get_repository, validated_filters
from backend.app.repositories.base import Repository
from backend.app.schemas.common import (
    AlertPage,
    CategoryCount,
    FilterParams,
    InvestigationResponse,
    ModelPerformanceResponse,
    OverviewResponse,
    SocRuleSummary,
    SourceTargetItem,
    SourcesTargetsSummary,
    TimelinePoint,
)

router = APIRouter(prefix="/api/v1")


@router.get("/overview", response_model=OverviewResponse)
async def overview(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.overview(filters)


@router.get("/overview/timeline", response_model=list[TimelinePoint])
async def overview_timeline(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.timeline(filters)


@router.get("/threats/by-category", response_model=list[CategoryCount])
async def threats_by_category(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.threats_by_category(filters)


@router.get("/sources-targets", response_model=list[SourceTargetItem])
async def sources_targets(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.sources_targets(filters)


@router.get("/sources-targets/summary", response_model=SourcesTargetsSummary)
async def sources_targets_summary(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.sources_targets_summary(filters)


@router.get("/investigations/{ip}", response_model=InvestigationResponse)
async def investigation(ip: IPvAnyAddress, filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.investigation(str(ip), filters)


@router.get("/alerts", response_model=AlertPage)
async def alerts(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.alerts(filters)


@router.get("/soc-rules", response_model=list[SocRuleSummary])
async def soc_rules(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.soc_rules(filters)


@router.get("/model-performance", response_model=ModelPerformanceResponse)
async def model_performance(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.model_performance(filters)
