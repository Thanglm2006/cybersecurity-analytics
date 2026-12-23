from __future__ import annotations

import math
from typing import Any

# Base continuous severity score (1.0 - 4.0) mapped from UNSW-NB15 attack categories.
ATTACK_CATEGORY_SEVERITY: dict[str, float] = {
    "Reconnaissance": 1.1,
    "Analysis": 1.4,
    "Fuzzers": 2.0,
    "Generic": 2.35,
    "DoS": 3.05,
    "Exploits": 3.4,
    "Backdoors": 3.8,
    "Shellcode": 3.9,
    "Worms": 4.0,
    "Unknown": 2.2,
}

# Output linguistic sets over [0, 100] risk-response score.
OUTPUT_SETS: dict[str, tuple[float, float, float, float]] = {
    "watchlist": (0.0, 0.0, 18.0, 38.0),
    "rate_limit": (22.0, 42.0, 50.0, 68.0),
    "block_patch": (50.0, 68.0, 74.0, 88.0),
    "emergency_isolate": (72.0, 86.0, 100.0, 100.0),
}

OUTPUT_META: dict[str, dict[str, Any]] = {
    "emergency_isolate": {
        "tier": 4,
        "label": "Khẩn cấp — Cô lập ngay",
        "color": "#f43f5e",
        "action": "Cô lập máy đích khỏi VLAN, chặn ngay IP nguồn & điều tra forensic",
        "steps": [
            "Cô lập ngay máy đích khỏi mạng nội bộ (giữ session forensic nếu cần).",
            "Chặn IP nguồn (và dải C2 liên quan) trên firewall biên / EDR.",
            "Chụp process list, kết nối đang mở, kiểm tra persistence/backdoor.",
            "Quét host lân cận cùng subnet tìm dấu hiệu lây lan ngang.",
        ],
    },
    "block_patch": {
        "tier": 3,
        "label": "Cao — Chặn nguồn & Vá lỗi",
        "color": "#f97316",
        "action": "Chặn IP nguồn trên firewall/WAF, kiểm tra CVE và vá dịch vụ đích",
        "steps": [
            "Áp rule DROP hoặc chặn tạm thời đối với IP nguồn.",
            "Xác định cổng/dịch vụ đích bị nhắm và đối chiếu bản vá CVE.",
            "Kiểm tra log ứng dụng xác nhận tấn công đã bị chặn hoàn toàn.",
            "Theo dõi lưu lượng dịch vụ đích trong 24 giờ kế tiếp.",
        ],
    },
    "rate_limit": {
        "tier": 2,
        "label": "Trung bình — Giới hạn tốc độ & Rà soát",
        "color": "#eab308",
        "action": "Áp rate-limit, tăng mức logging và rà soát cấu hình dịch vụ",
        "steps": [
            "Bật giới hạn tốc độ kết nối (rate-limit) theo nguồn.",
            "Tăng mức logging cho dịch vụ đích để bắt dấu hiệu leo thang.",
            "Rà soát cấu hình dịch vụ, tắt cổng/phương thức không dùng.",
            "Cập nhật ngưỡng cảnh báo IDS nếu mẫu lặp tăng lên.",
        ],
    },
    "watchlist": {
        "tier": 1,
        "label": "Thấp — Ghi nhận & Giám sát",
        "color": "#22c55e",
        "action": "Đưa IP nguồn vào watchlist theo dõi hành vi tiếp diễn",
        "steps": [
            "Ghi nhận sự kiện và IP nguồn vào danh sách giám sát (watchlist).",
            "Đảm bảo các cổng không cần thiết đã được đóng và ẩn banner.",
            "Tự động nâng mức nếu IP nguồn xuất hiện thêm chiến thuật mới.",
        ],
    },
}

# Complete 4x4 Mamdani rule base: (severity_term, count_term) -> output_term
RULE_BASE: list[tuple[str, str, str]] = [
    ("critical", "surge", "emergency_isolate"),
    ("critical", "high", "emergency_isolate"),
    ("critical", "medium", "emergency_isolate"),
    ("critical", "low", "block_patch"),
    ("high", "surge", "emergency_isolate"),
    ("high", "high", "block_patch"),
    ("high", "medium", "block_patch"),
    ("high", "low", "rate_limit"),
    ("medium", "surge", "block_patch"),
    ("medium", "high", "rate_limit"),
    ("medium", "medium", "rate_limit"),
    ("medium", "low", "watchlist"),
    ("low", "surge", "rate_limit"),
    ("low", "high", "rate_limit"),
    ("low", "medium", "watchlist"),
    ("low", "low", "watchlist"),
]


def _trapmf(x: float, a: float, b: float, c: float, d: float) -> float:
    if x < a or x > d:
        return 0.0
    if b <= x <= c:
        return 1.0
    if a <= x < b:
        return (x - a) / (b - a) if b > a else 1.0
    if c < x <= d:
        return (d - x) / (d - c) if d > c else 1.0
    return 0.0


def fuzzify_severity(severity: float) -> dict[str, float]:
    s = max(1.0, min(4.0, float(severity)))
    return {
        "low": round(_trapmf(s, 1.0, 1.0, 1.35, 2.05), 4),
        "medium": round(_trapmf(s, 1.55, 2.0, 2.45, 3.05), 4),
        "high": round(_trapmf(s, 2.55, 3.0, 3.4, 3.8), 4),
        "critical": round(_trapmf(s, 3.4, 3.75, 4.0, 4.0), 4),
    }


def fuzzify_attack_count(count: int) -> dict[str, float]:
    # Log10 scale handles 1..250,000+ flows smoothly:
    # 1 -> 0.0 | 10 -> 1.0 | 100 -> 2.0 | 1,000 -> 3.0 | 10,000 -> 4.0 | 100,000 -> 5.0
    c = max(0.0, math.log10(max(1, int(count))))
    return {
        "low": round(_trapmf(c, 0.0, 0.0, 0.85, 1.6), 4),
        "medium": round(_trapmf(c, 1.0, 1.7, 2.35, 3.05), 4),
        "high": round(_trapmf(c, 2.4, 3.05, 3.65, 4.35), 4),
        "surge": round(_trapmf(c, 3.7, 4.35, 6.5, 6.5), 4),
    }


def _output_term_for_score(score: float) -> str:
    if score >= 76.0:
        return "emergency_isolate"
    if score >= 56.0:
        return "block_patch"
    if score >= 33.0:
        return "rate_limit"
    return "watchlist"


def evaluate_fuzzy_response(
    *,
    attack_cat: str,
    attack_count: int,
    asset_weight: float = 1.0,
    severity_override: float | None = None,
) -> dict[str, Any]:
    base_sev = float(severity_override) if severity_override is not None else ATTACK_CATEGORY_SEVERITY.get(attack_cat, 2.2)
    # Asset weight gently shifts effective severity inside [1.0, 4.0]
    weight_shift = (max(0.5, min(5.0, float(asset_weight))) - 1.0) * 0.25
    effective_sev = max(1.0, min(4.0, base_sev + weight_shift))

    sev_mu = fuzzify_severity(effective_sev)
    cnt_mu = fuzzify_attack_count(attack_count)

    # Rule firing (Mamdani MIN operator) + MAX aggregation per output term
    aggregated: dict[str, float] = {k: 0.0 for k in OUTPUT_SETS}
    fired_rules: list[dict[str, Any]] = []
    for s_term, c_term, o_term in RULE_BASE:
        strength = min(sev_mu[s_term], cnt_mu[c_term])
        if strength > 0.0:
            if strength > aggregated[o_term]:
                aggregated[o_term] = strength
            fired_rules.append(
                {
                    "rule": f"IF severity IS {s_term} AND count IS {c_term} THEN response IS {o_term}",
                    "severity_term": s_term,
                    "count_term": c_term,
                    "output_term": o_term,
                    "severity_mu": round(sev_mu[s_term], 3),
                    "count_mu": round(cnt_mu[c_term], 3),
                    "strength": round(strength, 3),
                }
            )
    fired_rules.sort(key=lambda r: r["strength"], reverse=True)

    # Centroid defuzzification over 101 discrete points [0..100]
    num = 0.0
    den = 0.0
    curve: list[dict[str, float]] = []
    for x in range(0, 101, 2):
        xf = float(x)
        point_mu = 0.0
        entry: dict[str, float] = {"x": xf}
        for o_term, (a, b, c, d) in OUTPUT_SETS.items():
            raw = _trapmf(xf, a, b, c, d)
            clipped = min(aggregated[o_term], raw)
            entry[o_term] = round(raw, 3)
            if clipped > point_mu:
                point_mu = clipped
        entry["aggregated"] = round(point_mu, 3)
        curve.append(entry)
        num += xf * point_mu
        den += point_mu

    crisp_score = round((num / den) if den > 0 else 20.0, 2)
    chosen_term = _output_term_for_score(crisp_score)
    meta = OUTPUT_META[chosen_term]

    return {
        "attack_cat": attack_cat,
        "attack_count": int(attack_count),
        "asset_weight": round(float(asset_weight), 2),
        "base_severity": round(base_sev, 2),
        "effective_severity": round(effective_sev, 2),
        "log10_count": round(math.log10(max(1, int(attack_count))), 2),
        "severity_memberships": sev_mu,
        "count_memberships": cnt_mu,
        "output_strengths": {k: round(v, 3) for k, v in aggregated.items()},
        "crisp_score": crisp_score,
        "response_code": chosen_term,
        "response_tier": meta["tier"],
        "response_label": meta["label"],
        "response_color": meta["color"],
        "recommended_action": meta["action"],
        "playbook_steps": meta["steps"],
        "fired_rules": fired_rules,
        "defuzz_curve": curve,
    }
