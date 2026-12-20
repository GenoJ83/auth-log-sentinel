# Linux Auth & SSHD Log Intrusion Sentinel

[![CI](https://github.com/GenoJ83/auth-log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/auth-log-sentinel/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/auth-log-sentinel/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency Linux `auth.log` / SSHD intrusion detector** that identifies brute-force bursts, password-spraying across accounts, post-failure account compromises, and direct root password logins—generating ready-to-review **`nftables` blocklists** and JSON triage reports.

---

## Architecture

```mermaid
flowchart LR
    Log["/var/log/auth.log"] --> Parser["parse_auth_log() (SSHD Regex Parser)"]
    Parser --> Detector["AuthSentinel (AUTH001–AUTH004)"]
    Detector --> Alerts["JSON / Terminal Intrusion Report"]
    Detector --> NFT["nftables Drop-Set Blocklist"]
```

---

## Installation & Quickstart

```bash
git clone https://github.com/GenoJ83/auth-log-sentinel.git
cd auth-log-sentinel
pip install -e ".[dev]"

# Analyze sample SSHD log (exits 1 when alerts fire)
python -m src.cli analyze --input examples/sample_auth.log

# Generate defensive nftables blocklist snippet
python -m src.cli blocklist --input examples/sample_auth.log
```

## Detection Rules (`AUTH001`–`AUTH004`)

| Rule ID | Severity | MITRE ATT&CK | Condition |
|---|---|---|---|
| `AUTH001` | `HIGH` | `T1110.001` | Repeated failed SSH logins from a single IP (`>= 5`) |
| `AUTH002` | `HIGH` | `T1110.003` | Failed logins spraying across `>= 4` distinct usernames |
| `AUTH003` | `CRITICAL` | `T1078` | Successful login immediately following `>= 3` failures from same IP |
| `AUTH004` | `CRITICAL` | `T1078.003` | Direct `root` password authentication accepted |

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `auth-log-sentinel` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
