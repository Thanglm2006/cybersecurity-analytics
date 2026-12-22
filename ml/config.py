from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ATTACK_KEY_TO_NAME: dict[int, str] = {
    1: "Reconnaissance",
    2: "Analysis",
    3: "Fuzzers",
    4: "Generic",
    5: "DoS",
    6: "Exploits",
    7: "Shellcode",
    8: "Backdoors",
    9: "Worms",
    99: "Unknown",
}

ATTACK_NAME_TO_KEY: dict[str, int] = {v: k for k, v in ATTACK_KEY_TO_NAME.items()}

ATTACK_SEVERITY: dict[int, int] = {
    1: 1,
    2: 1,
    3: 2,
    4: 2,
    5: 3,
    6: 3,
    7: 4,
    8: 4,
    9: 4,
    99: 2,
}


@dataclass(frozen=True)
class MLConfig:
    dsn: str | None = os.getenv("DW_DSN")
    models_dir: Path = ROOT / "models"
    reports_dir: Path = ROOT / "reports"
    random_state: int = 42
    target_fpr: float = 0.05
    sample_limit: int | None = None
    include_ttl_ablation: bool = True


def get_config() -> MLConfig:
    sample_env = os.getenv("ML_SAMPLE_LIMIT")
    return MLConfig(
        dsn=os.getenv("DW_DSN"),
        models_dir=Path(os.getenv("ML_MODELS_DIR", str(ROOT / "models"))),
        reports_dir=Path(os.getenv("ML_REPORTS_DIR", str(ROOT / "reports"))),
        random_state=int(os.getenv("ML_RANDOM_STATE", "42")),
        target_fpr=float(os.getenv("ML_TARGET_FPR", "0.05")),
        sample_limit=int(sample_env) if sample_env else None,
    )
