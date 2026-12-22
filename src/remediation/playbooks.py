"""Domain-specific incident response playbook lookup and Markdown brief renderer for auth-log-sentinel."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1110.001': PlaybookStep('T1110.001', 'Apply nftables Drop-Set', 'Review generated nftables blocklist and apply rate limiting or fail2ban jail on SSHD.'),
    'T1078': PlaybookStep('T1078', 'Contain Suspected Post-Failure Compromise', 'Terminate active SSH sessions for affected account, rotate keys/passwords, and inspect bash history.'),
    'T1078.003': PlaybookStep('T1078.003', 'Disable Direct Root Password Login', 'Set PermitRootLogin prohibit-password and PasswordAuthentication no in /etc/ssh/sshd_config.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
