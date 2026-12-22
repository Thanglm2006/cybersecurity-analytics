from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ReconciliationResult:
    connection_rows: int
    security_rows: int
    invalid_ports: int
    duplicate_flow_ids: int

    @property
    def passed(self) -> bool:
        return self.invalid_ports == 0 and self.duplicate_flow_ids == 0


def assert_reconciliation(result: ReconciliationResult) -> None:
    if not result.passed:
        raise ValueError(f"Data reconciliation failed: {result}")
