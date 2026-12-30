"""Health check terpisah untuk liveness dan readiness (APP-02)."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

__all__ = ["CheckResult", "DependencyCheck", "Readiness", "ReadinessReport"]


@dataclass(frozen=True, slots=True)
class DependencyCheck:
    """Definisi pemeriksaan kesehatan satu dependensi."""

    name: str
    check: Callable[[], bool | Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Hasil pemeriksaan satu dependensi."""

    name: str
    healthy: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Konversi hasil ke dict serializable."""
        data: dict[str, Any] = {"name": self.name, "healthy": self.healthy}
        if self.error is not None:
            data["error"] = self.error
        return data


@dataclass(frozen=True, slots=True)
class ReadinessReport:
    """Laporan gabungan seluruh readiness check."""

    ready: bool
    checks: tuple[CheckResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Konversi laporan ke payload JSON."""
        return {
            "status": "ready" if self.ready else "not_ready",
            "checks": [item.to_dict() for item in self.checks],
        }


class Readiness:
    """Runner concurrent untuk memeriksa seluruh dependensi dengan batas timeout."""

    def __init__(
        self,
        checks: Sequence[DependencyCheck] = (),
        *,
        timeout: float = 2.0,
    ) -> None:
        self._checks = tuple(checks)
        self._timeout = timeout

    async def _run_one(self, dep: DependencyCheck) -> CheckResult:
        try:
            res = dep.check()
            if inspect.isawaitable(res):
                ok = bool(await asyncio.wait_for(res, timeout=self._timeout))
            else:
                ok = bool(res)
            return CheckResult(name=dep.name, healthy=ok)
        except TimeoutError:
            return CheckResult(name=dep.name, healthy=False, error="timeout")
        except Exception as exc:
            return CheckResult(name=dep.name, healthy=False, error=str(exc))

    async def check(self) -> ReadinessReport:
        """Jalankan seluruh dependency check secara bersamaan."""
        if not self._checks:
            return ReadinessReport(ready=True, checks=())
        results = await asyncio.gather(*(self._run_one(dep) for dep in self._checks))
        ready = all(item.healthy for item in results)
        return ReadinessReport(ready=ready, checks=tuple(results))
