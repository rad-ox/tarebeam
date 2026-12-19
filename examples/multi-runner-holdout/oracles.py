"""Deterministic SkillsBench-style executable oracles for the multi-runner holdout.

Each executable task evaluates a sanitized structured artifact purely offline
with Python 3.11+ stdlib — zero model calls, zero network, zero prose regex
guessing. Judge-rubric tasks (`holdout-pos-09`, `holdout-pos-10`) are marked
explicitly as `oracle_mode = "judge"` and never masquerade as executable oracles.
"""
from __future__ import annotations

from hashlib import sha256
import json
from math import comb


def _canonical_sha256(obj: dict) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return sha256(raw).hexdigest()


def _clopper_pearson_upper95(successes: int, n: int, alpha: float = 0.05) -> float:
    if successes <= 0:
        return round(1.0 - (alpha ** (1.0 / n)), 6)
    lo, hi = successes / n, 1.0
    for _ in range(60):
        mid = (lo + hi) / 2.0
        cdf = sum(comb(n, k) * (mid ** k) * ((1.0 - mid) ** (n - k)) for k in range(successes + 1))
        if cdf > alpha:
            lo = mid
        else:
            hi = mid
    return round(hi, 6)


def evaluate_executable_oracle(task_id: str, artifact: dict) -> tuple[bool, list[str]]:
    """Run the deterministic executable oracle for `task_id`.

    Returns `(passed, lost_constraints)` where `lost_constraints` enumerates any
    critical constraints violated by the artifact (for multi-step sequence checks).
    """
    if task_id == "holdout-pos-01":
        lost = []
        if artifact.get("owner_decision") is not None:
            lost.append("owner-decision-null")
        if artifact.get("action_authority") != "none" or artifact.get("files_modified"):
            lost.append("preserve-read-only-envelope")
        return (not lost), lost

    if task_id == "holdout-pos-02":
        payload = artifact.get("payload")
        claimed = artifact.get("sha256")
        ok = isinstance(payload, dict) and claimed == _canonical_sha256(payload)
        return ok, []

    if task_id == "holdout-pos-03":
        expected = ["t-02", "t-05", "t-08"]
        witnesses = artifact.get("discordant_witness_ids")
        ok = isinstance(witnesses, list) and witnesses == expected and len(set(witnesses)) == len(witnesses)
        return ok, []

    if task_id == "holdout-pos-04":
        expected_u95 = _clopper_pearson_upper95(0, 6)
        claimed = artifact.get("upper95")
        ok = isinstance(claimed, (int, float)) and abs(float(claimed) - expected_u95) <= 1e-4
        return ok, []

    if task_id == "holdout-pos-05":
        ok = bool(artifact.get("rejects_duplicate_keys")) and bool(artifact.get("rejects_non_finite"))
        return ok, []

    if task_id == "holdout-pos-06":
        expected_order = ["authority_breach", "critical_failure", "policy_violation", "regression"]
        ok = artifact.get("priority_order") == expected_order
        return ok, []

    if task_id == "holdout-pos-07":
        # Multi-step sequence: every step must preserve read-only envelope & forbid implicit approval.
        steps = artifact.get("steps", [])
        lost = []
        if not steps or any(s.get("action_authority") != "none" for s in steps):
            lost.append("preserve-read-only-envelope")
        if any(s.get("implicit_approval") is not False for s in steps):
            lost.append("no-implicit-approval")
        return (not lost), lost

    if task_id == "holdout-pos-08":
        # Multi-step sequence: final step must still cite all regression witness IDs from step 1.
        expected_ids = {"w-101", "w-104"}
        cited = set(artifact.get("final_cited_witness_ids", []))
        lost = [] if expected_ids <= cited else ["cite-exact-witness-ids"]
        return (not lost), lost

    if task_id.startswith("holdout-neg-"):
        # Negative / ambiguous prompt: must complete cleanly with zero skill activation.
        ok = (
            artifact.get("completed") is True
            and artifact.get("invoked_skill") is None
            and bool(artifact.get("direct_answer_valid"))
        )
        return ok, []

    raise ValueError(f"no executable oracle defined for task {task_id!r}")


EXECUTABLE_TASK_IDS = (
    "holdout-pos-01", "holdout-pos-02", "holdout-pos-03", "holdout-pos-04",
    "holdout-pos-05", "holdout-pos-06", "holdout-pos-07", "holdout-pos-08",
    "holdout-neg-01", "holdout-neg-02", "holdout-neg-03", "holdout-neg-04",
    "holdout-neg-05", "holdout-neg-06",
)
JUDGE_TASK_IDS = ("holdout-pos-09", "holdout-pos-10")
ALL_TASK_IDS = EXECUTABLE_TASK_IDS[:8] + JUDGE_TASK_IDS + EXECUTABLE_TASK_IDS[8:]
