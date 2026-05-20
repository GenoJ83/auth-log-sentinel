"""Structured Linux /var/log/auth.log SSHD event parser."""
from __future__ import annotations

import pathlib
import re
from dataclasses import asdict, dataclass
from typing import Any

FAILED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed\s+(?P<method>\w+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_RE = re.compile(
    r"^(?P<ts>\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"Accepted\s+(?P<method>\w+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: str
    outcome: str  # FAILED, ACCEPTED
    method: str
    username: str
    source_ip: str
    invalid_user: bool
    line_number: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_auth_log(text: str) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m_fail = FAILED_RE.match(line)
        if m_fail:
            events.append(AuthEvent(
                timestamp=m_fail.group("ts"),
                outcome="FAILED",
                method=m_fail.group("method"),
                username=m_fail.group("user"),
                source_ip=m_fail.group("ip"),
                invalid_user=bool(m_fail.group("invalid")),
                line_number=idx,
            ))
            continue
        m_acc = ACCEPTED_RE.match(line)
        if m_acc:
            events.append(AuthEvent(
                timestamp=m_acc.group("ts"),
                outcome="ACCEPTED",
                method=m_acc.group("method"),
                username=m_acc.group("user"),
                source_ip=m_acc.group("ip"),
                invalid_user=False,
                line_number=idx,
            ))
    return events


def parse_auth_file(path: str | pathlib.Path) -> list[AuthEvent]:
    return parse_auth_log(pathlib.Path(path).read_text(encoding="utf-8", errors="replace"))
