"""Comprehensive unit and CLI E2E tests for auth-log-sentinel."""
from __future__ import annotations

import json
import subprocess
import sys

from src.core.parser import parse_auth_file, parse_auth_log
from src.engine.detector import AuthSentinel


def test_detects_all_four_intrusion_rules_and_renders_nftables():
    evs = parse_auth_file("examples/sample_auth.log")
    assert len(evs) == 7
    rep = AuthSentinel.analyze(evs, brute_threshold=5, spray_users=4)
    ids = {a["rule_id"] for a in rep["alerts"]}
    assert ids == {"AUTH001", "AUTH002", "AUTH003", "AUTH004"}
    assert rep["recommended_blocklist"] == ["198.51.100.71"]

    nft = AuthSentinel.render_nftables_blocklist(rep["recommended_blocklist"])
    assert "table inet filter" in nft and "198.51.100.71" in nft
    assert "No IPs" in AuthSentinel.render_nftables_blocklist([])


def test_auth_sentinel_cli_analyze_and_blocklist(tmp_path):
    p = subprocess.run([sys.executable, "-m", "src.cli", "analyze", "--input", "examples/sample_auth.log", "--json"], capture_output=True, text=True)
    assert p.returncode == 1
    assert json.loads(p.stdout)["alert_count"] == 4

    pb = subprocess.run([sys.executable, "-m", "src.cli", "blocklist", "--input", "examples/sample_auth.log"], capture_output=True, text=True, check=True)
    assert "198.51.100.71" in pb.stdout

    clean = tmp_path / "clean.log"
    clean.write_text("Dec 20 09:00:00 host sshd[9]: Accepted publickey for alice from 203.0.113.5 port 50000 ssh2\n", encoding="utf-8")
    assert len(parse_auth_log(clean.read_text(encoding="utf-8"))) == 1
    pc = subprocess.run([sys.executable, "-m", "src.cli", "analyze", "--input", str(clean)], capture_output=True, text=True, check=True)
    assert "CLEAR" in pc.stdout


def test_auth_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    assert cli_main(["analyze", "--input", "examples/sample_auth.log"]) == 1
    assert cli_main(["analyze", "--input", "examples/sample_auth.log", "--json"]) == 1
    assert cli_main(["blocklist", "--input", "examples/sample_auth.log"]) == 0
    clean = tmp_path / "ok.log"
    clean.write_text("Dec 20 09:00:00 host sshd[9]: Accepted publickey for alice from 203.0.113.5 port 50000 ssh2\n", encoding="utf-8")
    assert cli_main(["analyze", "--input", str(clean)]) == 0
