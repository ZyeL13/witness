"""Finding model, verdict aggregation, canonical report digest.

Deterministic only: no timestamps, durations, or host paths may enter the
canonical section, otherwise two runs on the same (base, head, policy, env)
would produce different digests.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

SEVERITIES = ("PASS", "REVIEW", "BLOCK")
_SEVERITY_RANK = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}
EXIT_CODES = {"PASS": 0, "BLOCK": 1, "REVIEW": 2}


@dataclass
class Finding:
    rule_id: str
    severity: str  # BLOCK | REVIEW
    file: str = ""
    symbol: str = ""
    reason_code: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "symbol": self.symbol,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }

    def sort_key(self) -> tuple:
        return (self.rule_id, self.file, self.symbol, self.reason_code, self.detail)


def sort_and_dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in sorted(findings, key=lambda x: x.sort_key()):
        key = (f.rule_id, f.severity, f.file, f.symbol, f.reason_code, f.detail)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def aggregate(findings: list[Finding]) -> tuple[str, int]:
    """BLOCK > REVIEW > PASS. Returns (verdict, exit_code)."""
    verdict = "PASS"
    for f in findings:
        if _SEVERITY_RANK.get(f.severity, 0) > _SEVERITY_RANK[verdict]:
            verdict = f.severity
    return verdict, EXIT_CODES[verdict]


def canonical_digest(canonical: dict) -> str:
    blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()


def build_report(
    *,
    base_sha: str,
    head_sha: str,
    policy_sha256: str,
    env_lock_sha256: str,
    runs: dict,
    findings: list[Finding],
    infra_error: bool,
    nonce: str,
    duration_ms: int,
) -> dict:
    findings = sort_and_dedupe(findings)
    verdict, exit_code = aggregate(findings)
    canonical = {
        "base_sha": base_sha,
        "head_sha": head_sha,
        "policy_sha256": policy_sha256,
        "env_lock_sha256": env_lock_sha256,
        "runs": runs,
        "findings": [f.to_dict() for f in findings],
    }
    return {
        "schema_version": 1,
        "verdict": verdict,
        "exit_code": exit_code,
        "infra_error": infra_error,
        "canonical": canonical,
        "report_digest_sha256": canonical_digest(canonical),
        "runtime_meta": {"nonce": nonce, "duration_ms": duration_ms},
    }
