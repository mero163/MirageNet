"""MirageNet AI Threat Analysis Engine: Behavioral classification, MITRE ATT&CK mapping, risk scoring & Explainable AI."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


def _token_pattern(token: str) -> str:
    """Whole-word match for plain words (so `id` does not match `hidden`), substring match otherwise."""
    escaped = re.escape(token.strip())
    if re.fullmatch(r"[A-Za-z0-9_]+", token.strip()):
        return rf"\b{escaped}\b"
    return escaped


# SQL comment marker: `--` standing alone (`admin' --`), not a CLI flag such as `ls --all`.
SQL_COMMENT_PATTERN = r"(?:^|[\s'\"])--(?:\s|$)"


@dataclass
class ThreatRule:
    pattern_tokens: tuple[str, ...]
    category: str
    mitre_tactic: str
    mitre_id: str
    mitre_name: str
    base_risk: int
    rationale: str
    recommendation: str
    extra_patterns: tuple[str, ...] = ()
    _regex: re.Pattern[str] | None = field(default=None, init=False, repr=False, compare=False)

    @property
    def regex(self) -> re.Pattern[str] | None:
        if self._regex is None:
            parts = [_token_pattern(t) for t in self.pattern_tokens] + list(self.extra_patterns)
            if not parts:
                return None
            self._regex = re.compile("|".join(parts), re.IGNORECASE)
        return self._regex

    def matches(self, text: str) -> bool:
        regex = self.regex
        return bool(regex and regex.search(text))


CREDENTIAL_RULE = ThreatRule(
    pattern_tokens=("aws_credentials", "id_rsa", ".env", "db_backup", "payroll_2026", "/etc/shadow"),
    category="Credential & Sensitive Data Access",
    mitre_tactic="Credential Access / Collection",
    mitre_id="T1552.001",
    mitre_name="Unsecured Credentials: Credentials In Files",
    base_risk=88,
    rationale="Attempted read/exfiltration of a monitored Digital Canary honeyfile containing decoy credentials or sensitive records.",
    recommendation="Rotate exposed service tokens immediately, enforce secrets vaulting, and isolate the source session.",
)

THREAT_RULES: list[ThreatRule] = [
    CREDENTIAL_RULE,
    ThreatRule(
        pattern_tokens=("' or 1=1", "or 1=1", "union select", "drop table", "admin'"),
        extra_patterns=(SQL_COMMENT_PATTERN,),
        category="SQL Injection Probe",
        mitre_tactic="Initial Access",
        mitre_id="T1190",
        mitre_name="Exploit Public-Facing Application",
        base_risk=84,
        rationale="Input payload matches SQL injection tautology or union-based query manipulation against the decoy admin interface.",
        recommendation="Enforce parameterized queries, enable WAF SQLi ruleset, and audit authentication endpoints.",
    ),
    ThreatRule(
        pattern_tokens=("/etc/passwd", "sudo", "chmod 777", "su"),
        category="Privilege Escalation & Account Discovery",
        mitre_tactic="Privilege Escalation",
        mitre_id="T1548",
        mitre_name="Abuse Elevation Control Mechanism",
        base_risk=76,
        rationale="Command sequence probes local user account files or attempts privilege elevation inside the isolated host.",
        recommendation="Audit sudoers policy, enforce least-privilege RBAC, and monitor /etc/passwd access.",
    ),
    ThreatRule(
        pattern_tokens=("curl", "wget", "nc", "scp", "base64"),
        category="Potential Exfiltration / Payload Fetch",
        mitre_tactic="Exfiltration",
        mitre_id="T1048",
        mitre_name="Exfiltration Over Alternative Protocol",
        base_risk=80,
        rationale="Outbound transfer or encoding utility invoked inside the sandbox, indicative of staging or data exfiltration.",
        recommendation="Restrict egress firewall rules to allowlisted destinations and inspect outbound DNS/HTTP traffic.",
    ),
    ThreatRule(
        pattern_tokens=("uname", "whoami", "id", "ps", "netstat", "env", "find", "ls"),
        category="System & Environment Discovery",
        mitre_tactic="Discovery",
        mitre_id="T1082",
        mitre_name="System Information Discovery",
        base_risk=32,
        rationale="Session enumerated host identity, running processes, network sockets, or directory structure.",
        recommendation="Continue passive observation in deception sandbox; correlate with subsequent lateral or credential activity.",
    ),
]

FALLBACK_RULE = ThreatRule(
    pattern_tokens=(),
    category="Interactive Sandbox Activity",
    mitre_tactic="Execution",
    mitre_id="T1059",
    mitre_name="Command and Scripting Interpreter",
    base_risk=20,
    rationale="Routine or exploratory interaction recorded inside the isolated deception environment.",
    recommendation="Maintain session monitoring and retain encrypted audit trail.",
)


def risk_level_for(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


class AIThreatAnalyzer:
    """Explainable rule-based analyzer that scores events, maps MITRE ATT&CK, and produces human-readable SOC insights."""

    def classify(self, raw_input: str, canary_trigger: dict[str, Any] | None = None) -> ThreatRule:
        # A canary hit is by definition access to a monitored credential/sensitive honeyfile,
        # even when the raw input (e.g. a beacon URL) does not name the file.
        if canary_trigger:
            return CREDENTIAL_RULE
        for rule in THREAT_RULES:
            if rule.matches(raw_input):
                return rule
        return FALLBACK_RULE

    def analyze_event(
        self,
        event_type: str,
        raw_input: str,
        canary_trigger: dict[str, Any] | None,
        session_history_count: int,
        previous_risk: int,
    ) -> dict[str, Any]:
        matched_rule = self.classify(raw_input, canary_trigger)

        # Dynamic behavioral risk calculation (anomaly boost for repeated actions & canary hits)
        risk_score = matched_rule.base_risk
        if canary_trigger:
            risk_score = max(risk_score, 92 if canary_trigger["sensitivity"] == "CRITICAL" else 82)
        if session_history_count >= 5:
            risk_score = min(100, risk_score + 6)
        if previous_risk >= 75 and risk_score >= 50:
            risk_score = min(100, risk_score + 5)

        risk_level = risk_level_for(risk_score)
        rationale = matched_rule.rationale
        if matched_rule is FALLBACK_RULE:
            rationale = f"Routine or exploratory '{event_type}' interaction recorded inside the isolated deception environment."

        explanation = (
            f"[{risk_level} | Score {risk_score}/100] {rationale} "
            f"Observed input: `{raw_input[:90]}`. "
            f"Note: Classified as a reviewable security indicator (MITRE {matched_rule.mitre_id}), not an automated attribution."
        )

        return {
            "category": matched_rule.category,
            "mitre_tactic": matched_rule.mitre_tactic,
            "mitre_id": matched_rule.mitre_id,
            "mitre_name": matched_rule.mitre_name,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "explanation": explanation,
            "recommendation": matched_rule.recommendation,
            "is_anomaly": risk_score >= 65 or canary_trigger is not None,
        }
