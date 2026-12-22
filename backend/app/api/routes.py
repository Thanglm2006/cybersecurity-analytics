from fastapi import APIRouter, Depends
from pydantic import IPvAnyAddress

from backend.app.api.deps import get_repository, validated_filters
from backend.app.repositories.base import Repository
from backend.app.schemas.common import (
    AlertPage,
    CategoryCount,
    FilterParams,
    IncidentPage,
    InvestigationResponse,
    MitreTacticItem,
    ModelPerformanceResponse,
    MultiStageAttacker,
    NetworkDirectionItem,
    OverviewResponse,
    PeakHoursResponse,
    PortEvasionItem,
    ProtocolProfileItem,
    SocRuleSummary,
    SourceTargetItem,
    SourcesTargetsSummary,
    SystemAttackProfile,
    SystemTimelineResponse,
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


@router.get("/security/mitre", response_model=list[MitreTacticItem])
async def security_mitre(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.mitre_tactics(filters)


@router.get("/security/multi-stage", response_model=list[MultiStageAttacker])
async def security_multi_stage(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.multi_stage_attackers(filters)


@router.get("/security/network-posture", response_model=list[NetworkDirectionItem])
async def security_network_posture(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.network_posture(filters)


@router.get("/security/protocol-profile", response_model=list[ProtocolProfileItem])
async def security_protocol_profile(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.protocol_profile(filters)


@router.get("/security/port-evasion", response_model=list[PortEvasionItem])
async def security_port_evasion(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.port_evasion(filters)


@router.get("/security/incidents", response_model=IncidentPage)
async def security_incidents(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.incidents(filters)


@router.get("/security/peak-hours", response_model=PeakHoursResponse)
async def security_peak_hours(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.peak_hours(filters)


@router.get("/security/systems", response_model=list[SystemAttackProfile])
async def security_systems(filters: FilterParams = Depends(validated_filters), repository: Repository = Depends(get_repository)):
    return await repository.system_profiles(filters)


@router.get("/security/systems/{ip}/timeline", response_model=SystemTimelineResponse)
async def security_system_timeline(
    ip: IPvAnyAddress,
    filters: FilterParams = Depends(validated_filters),
    repository: Repository = Depends(get_repository),
):
    return await repository.system_timeline(str(ip), filters)
