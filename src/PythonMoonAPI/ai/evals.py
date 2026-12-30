"""Eval runner untuk regresi kualitas sebelum deploy (AI-07).

Jalankan sebagai modul::

    python -m PythonMoonAPI.ai.evals --config eval.json

Exit code ``0`` bila lulus, ``1`` bila ada regresi di bawah baseline/threshold,
dan ``2`` bila konfigurasi tidak valid.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TypeVar

__all__ = [
    "EvalCase",
    "EvalFailure",
    "EvalReport",
    "Evaluator",
    "ExactContainsEvaluator",
    "main",
    "run_eval_suite",
]

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class EvalCase:
    """Satu kasus evaluasi."""

    id: str
    input: str
    expected: str


@dataclass(frozen=True, slots=True)
class EvalFailure:
    """Detail kasus yang gagal atau error."""

    case_id: str
    score: float
    detail: str


@dataclass(frozen=True, slots=True)
class EvalReport:
    """Ringkasan hasil eval suite."""

    suite: str
    total: int
    passed: int
    mean_score: float
    failures: tuple[EvalFailure, ...]
    baseline_score: float | None
    regression: float
    ok: bool


class Evaluator(Protocol):
    """Kontrak evaluator output model."""

    def evaluate(self, case: EvalCase, output: str) -> float:
        """Kembalikan skor 0..1 untuk output terhadap kasus."""
        ...


@dataclass(frozen=True, slots=True)
class ExactContainsEvaluator:
    """Evaluator yang menilai output mengandung ``expected`` (case-insensitive)."""

    case_sensitive: bool = False

    def evaluate(self, case: EvalCase, output: str) -> float:
        """Kembalikan 1.0 bila expected ditemukan, selain itu 0.0."""
        haystack = output if self.case_sensitive else output.lower()
        needle = case.expected if self.case_sensitive else case.expected.lower()
        if not needle.strip():
            return 0.0
        return 1.0 if needle in haystack else 0.0


async def run_eval_suite(
    cases: Sequence[EvalCase],
    generate: Callable[[EvalCase], Awaitable[str]],
    evaluator: Evaluator,
    *,
    suite: str,
    min_score: float = 1.0,
    baseline_score: float | None = None,
    max_regression: float = 0.0,
) -> EvalReport:
    """Jalankan eval set dan bandingkan dengan threshold serta baseline.

    Args:
        cases: Daftar kasus evaluasi.
        generate: Fungsi async yang menghasilkan output model untuk kasus.
        evaluator: Evaluator skor 0..1.
        suite: Nama suite.
        min_score: Skor rata-rata minimum agar lulus.
        baseline_score: Skor baseline sebelumnya (opsional).
        max_regression: Penurunan maksimum yang masih ditoleransi.

    Returns:
        EvalReport dengan ``ok`` bernilai ``False`` bila terjadi regresi.

    Examples:
        >>> async def gen(case): return case.expected
        >>> report = asyncio.run(run_eval_suite(
        ...     [EvalCase("1", "q", "a")], gen, ExactContainsEvaluator(), suite="s"
        ... ))
        >>> report.ok
        True

    """
    if min_score < 0 or min_score > 1:
        raise ValueError("min_score harus di antara 0 dan 1.")
    if max_regression < 0:
        raise ValueError("max_regression tidak boleh negatif.")

    scores: list[float] = []
    failures: list[EvalFailure] = []
    passed = 0
    for case in cases:
        try:
            output = await generate(case)
        except Exception as exc:
            score = 0.0
            detail = f"{type(exc).__name__}: {exc}"
        else:
            score = evaluator.evaluate(case, output)
            score = max(0.0, min(1.0, score))
            detail = "ok" if score >= 1.0 else "output tidak memenuhi ekspektasi"
        scores.append(score)
        if score >= 1.0:
            passed += 1
        else:
            failures.append(EvalFailure(case_id=case.id, score=score, detail=detail))

    total = len(cases)
    mean_score = sum(scores) / total if total else 0.0
    regression = max(0.0, baseline_score - mean_score) if baseline_score is not None else 0.0
    ok = total > 0 and mean_score >= min_score and regression <= max_regression
    return EvalReport(
        suite=suite,
        total=total,
        passed=passed,
        mean_score=mean_score,
        failures=tuple(failures),
        baseline_score=baseline_score,
        regression=regression,
        ok=ok,
    )


def _parse_config(path: Path) -> tuple[list[EvalCase], dict[str, str], dict[str, Any]]:
    data: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config harus berupa objek JSON.")
    raw_cases = data.get("cases")
    raw_outputs = data.get("outputs")
    if not isinstance(raw_cases, list) or not isinstance(raw_outputs, dict):
        raise ValueError("Config memerlukan 'cases' dan 'outputs'.")
    cases: list[EvalCase] = []
    for item in raw_cases:
        if not isinstance(item, dict):
            raise ValueError("Setiap case harus berupa objek.")
        case_id = item.get("id")
        case_input = item.get("input")
        expected = item.get("expected")
        if not all(isinstance(v, str) for v in (case_id, case_input, expected)):
            raise ValueError("Case memerlukan id, input, dan expected bertipe string.")
        cases.append(EvalCase(id=str(case_id), input=str(case_input), expected=str(expected)))
    outputs = {str(key): str(value) for key, value in raw_outputs.items()}
    meta: dict[str, Any] = {
        "suite": str(data.get("suite", path.stem)),
        "min_score": float(data.get("min_score", 1.0)),
        "baseline_score": (
            None if data.get("baseline_score") is None else float(data["baseline_score"])
        ),
        "max_regression": float(data.get("max_regression", 0.0)),
    }
    return cases, outputs, meta


async def _run_config(path: Path) -> EvalReport:
    cases, outputs, meta = _parse_config(path)

    async def generate(case: EvalCase) -> str:
        if case.id not in outputs:
            raise KeyError(f"output untuk case {case.id!r} tidak ada")
        return outputs[case.id]

    return await run_eval_suite(
        cases,
        generate,
        ExactContainsEvaluator(),
        suite=str(meta["suite"]),
        min_score=float(meta["min_score"]),
        baseline_score=meta["baseline_score"],
        max_regression=float(meta["max_regression"]),
    )


async def main(argv: Sequence[str] | None = None) -> int:
    """Entry point CLI eval runner.

    Args:
        argv: Argumen CLI; default ``sys.argv[1:]``.

    Returns:
        ``0`` lulus, ``1`` regresi, ``2`` argumen/konfigurasi tidak valid.

    """
    args = list(sys.argv[1:] if argv is None else argv)
    config_path: str | None = None
    index = 0
    while index < len(args):
        if args[index] == "--config" and index + 1 < len(args):
            config_path = args[index + 1]
            index += 2
            continue
        return 2
    if config_path is None:
        return 2
    try:
        report = await _run_config(Path(config_path))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Eval config error: {exc}\n")
        return 2
    status = "PASS" if report.ok else "FAIL"
    sys.stdout.write(
        f"[{status}] {report.suite}: score={report.mean_score:.3f} "
        f"({report.passed}/{report.total})\n"
    )
    for failure in report.failures:
        sys.stdout.write(f"  - {failure.case_id}: {failure.detail}\n")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
