from typing import Literal

from fastapi import APIRouter, Depends, Query
from pydantic import IPvAnyAddress

from backend.app.api.deps import get_repository, validated_filters
from backend.app.repositories.base import Repository
from backend.app.schemas.common import (
    AlertPage,
    CategoryCount,
    FilterParams,
    IncidentPage,
    IncidentStatus,
    IncidentTriageUpdate,
    InvestigationResponse,
    MitreTacticItem,
    ModelPerformanceResponse,
    MultiStageAttacker,
    NetworkDirectionItem,
    OlapAnalyticsResponse,
    OlapDiceResponse,
    OlapDrilldownResponse,
    OlapRollupRow,
    OlapSliceResponse,
    OverviewResponse,
    PeakHoursResponse,
    PlaybookTier,
    PortEvasionItem,
    ProtocolProfileItem,
    ResponseIncidentPage,
    SocRuleSummary,
    SourceTargetItem,
    SourcesTargetsSummary,
    SystemAttackProfile,
    SystemTimelineResponse,
    TimelinePoint,
)

PLAYBOOK_TIERS = [
    {
        "severity": 4,
        "label": "Critical",
        "categories": ["Worms", "Backdoors", "Shellcode"],
        "summary_action": "Cô lập máy đích, điều tra ngay",
        "steps": [
            "Cô lập ngay host đích khỏi VLAN/mạng nội bộ (giữ kết nối forensic nếu cần).",
            "Chặn IP nguồn (và dải C2 liên quan) trên firewall biên / EDR.",
            "Thu thập process list, socket mở, persistence keys và hash file khả nghi.",
            "Quét toàn bộ host lân cận cùng subnet tìm dấu hiệu lây lan ngang (Worms/Backdoors).",
            "Chỉ mở lại máy sau khi xác nhận sạch mã độc và vá lỗ hổng gốc.",
        ],
    },
    {
        "severity": 3,
        "label": "High",
        "categories": ["Exploits", "DoS"],
        "summary_action": "Chặn nguồn, kiểm tra bản vá, giới hạn tốc độ",
        "steps": [
            "Áp rule chặn tạm thời hoặc rate-limit đối với IP nguồn trên firewall/WAF.",
            "Xác định dịch vụ/cổng đích bị nhắm và đối chiếu CVE/bản vá mới nhất.",
            "Kiểm tra log ứng dụng/hệ điều hành xem exploit có thực thi thành công hay chưa.",
            "Giám sát CPU/RAM/băng thông của máy đích trong 24 giờ sau khi giảm thiểu.",
        ],
    },
    {
        "severity": 2,
        "label": "Medium",
        "categories": ["Fuzzers", "Generic"],
        "summary_action": "Theo dõi, rà soát cấu hình dịch vụ",
        "steps": [
            "Tăng mức logging cho dịch vụ đích và đưa IP nguồn vào danh sách theo dõi.",
            "Rà soát cấu hình dịch vụ, tắt các phương thức/cổng không cần thiết.",
            "Kiểm tra xem lưu lượng có chuyển thành hành vi khai thác (Exploits/S3) không.",
            "Cập nhật chữ ký IDS/ngưỡng cảnh báo nếu phát hiện mẫu lặp mới.",
        ],
    },
    {
        "severity": 1,
        "label": "Low",
        "categories": ["Reconnaissance", "Analysis"],
        "summary_action": "Ghi nhận, đưa vào danh sách giám sát",
        "steps": [
            "Ghi nhận IP nguồn vào watchlist theo dõi hành vi tiếp diễn.",
            "Đảm bảo các cổng không dùng đã được đóng và ẩn banner phiên bản dịch vụ.",
            "Tương quan lại nếu nguồn này chạm thêm tactic MITRE khác (kill-chain).",
        ],
    },
]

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


@router.get("/response/playbook", response_model=list[PlaybookTier])
async def response_playbook():
    return PLAYBOOK_TIERS


@router.get("/response/incidents", response_model=ResponseIncidentPage)
async def response_incidents(
    status: IncidentStatus | None = None,
    asset_weight: float = Query(default=1.0, ge=0.5, le=5.0),
    filters: FilterParams = Depends(validated_filters),
    repository: Repository = Depends(get_repository),
):
    return await repository.response_incidents(filters, status=status, asset_weight=asset_weight)


@router.patch("/response/incidents/{incident_key}")
async def update_incident_triage(
    incident_key: str,
    payload: IncidentTriageUpdate,
    repository: Repository = Depends(get_repository),
):
    return await repository.update_incident_triage(incident_key, payload)


@router.get("/olap/rollup", response_model=list[OlapRollupRow])
async def olap_rollup(repository: Repository = Depends(get_repository)):
    return await repository.olap_rollup()


@router.get("/olap/drilldown", response_model=OlapDrilldownResponse)
async def olap_drilldown(
    level: Literal["capture_session", "full_date", "hour_utc", "attack_cat", "service"] = "capture_session",
    capture_session: int | None = Query(default=None, ge=1, le=2),
    full_date: str | None = None,
    hour_utc: int | None = Query(default=None, ge=0, le=23),
    attack_cat: str | None = None,
    repository: Repository = Depends(get_repository),
):
    return await repository.olap_drilldown(
        level=level,
        session=capture_session,
        full_date=full_date,
        hour_utc=hour_utc,
        attack_cat=attack_cat,
    )


@router.get("/olap/slice", response_model=OlapSliceResponse)
async def olap_slice(
    dimension: Literal["capture_session", "proto", "service", "attack_cat", "tactic", "severity"] = "capture_session",
    value: str = Query(default="2", min_length=1, max_length=60),
    breakdown_by: Literal["capture_session", "proto", "service", "attack_cat", "tactic", "severity"] = "attack_cat",
    repository: Repository = Depends(get_repository),
):
    return await repository.olap_slice(dimension=dimension, value=value, breakdown_by=breakdown_by)


@router.get("/olap/dice", response_model=OlapDiceResponse)
async def olap_dice(
    sessions: str | None = Query(default=None, description="Comma-separated sessions, e.g. 1,2"),
    protos: str | None = Query(default=None, description="Comma-separated protocols, e.g. tcp,udp"),
    services: str | None = Query(default=None, description="Comma-separated services"),
    severities: str | None = Query(default=None, description="Comma-separated severities, e.g. 3,4"),
    categories: str | None = Query(default=None, description="Comma-separated attack categories"),
    hour_min: int = Query(default=0, ge=0, le=23),
    hour_max: int = Query(default=23, ge=0, le=23),
    limit: int = Query(default=50, ge=1, le=200),
    repository: Repository = Depends(get_repository),
):
    session_list = [int(x) for x in sessions.split(",") if x.strip().isdigit()] if sessions else None
    proto_list = [x.strip() for x in protos.split(",") if x.strip()] if protos else None
    service_list = [x.strip() for x in services.split(",") if x.strip()] if services else None
    sev_list = [int(x) for x in severities.split(",") if x.strip().isdigit()] if severities else None
    cat_list = [x.strip() for x in categories.split(",") if x.strip()] if categories else None
    return await repository.olap_dice(
        sessions=session_list,
        protos=proto_list,
        services=service_list,
        severities=sev_list,
        categories=cat_list,
        hour_min=hour_min,
        hour_max=hour_max,
        limit=limit,
    )


@router.get("/olap/analytics", response_model=OlapAnalyticsResponse)
async def olap_analytics(repository: Repository = Depends(get_repository)):
    return await repository.olap_analytics()
