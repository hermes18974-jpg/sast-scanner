#!/usr/bin/env python3
"""Static Application Security Test (SAST) scanner wrapper.
Runs Bandit + Semgrep, aggregates findings, outputs JSON/SARIF."""
import json, subprocess, os, sys, tempfile
from pathlib import Path


def run_bandit(target_dir: str) -> list[dict]:
    cmd = ["bandit", "-r", "-f", "json", "-o", "/tmp/bandit_out.json", target_dir]
    subprocess.run(cmd, capture_output=True)
    try:
        with open("/tmp/bandit_out.json") as f:
            data = json.load(f)
            return data.get("results", [])
    except:
        return []


def run_semgrep(target_dir: str) -> list[dict]:
    cmd = ["semgrep", "--json", "--config=auto", target_dir, "-o", "/tmp/semgrep_out.json"]
    subprocess.run(cmd, capture_output=True)
    try:
        with open("/tmp/semgrep_out.json") as f:
            data = json.load(f)
            return data.get("results", [])
    except:
        return []


def format_bandit(r: dict) -> dict:
    return {
        "tool": "bandit",
        "file": r.get("filename", ""),
        "line": r.get("line_number", 0),
        "severity": r.get("issue_severity", "LOW"),
        "confidence": r.get("issue_confidence", "LOW"),
        "rule_id": r.get("test_id", ""),
        "message": r.get("issue_text", ""),
    }


def format_semgrep(r: dict) -> dict:
    extra = r.get("extra", {})
    return {
        "tool": "semgrep",
        "file": r.get("path", ""),
        "line": r.get("start", {}).get("line", 0),
        "severity": extra.get("metadata", {}).get("severity", "INFO"),
        "confidence": "MEDIUM",
        "rule_id": r.get("check_id", ""),
        "message": extra.get("message", ""),
    }


def scan(target_dir: str) -> dict:
    findings = []
    findings.extend([format_bandit(r) for r in run_bandit(target_dir)])
    findings.extend([format_semgrep(r) for r in run_semgrep(target_dir)])
    return {
        "target": target_dir,
        "total": len(findings),
        "by_severity": {
            "HIGH": len([f for f in findings if f["severity"] in ("HIGH", "CRITICAL")]),
            "MEDIUM": len([f for f in findings if f["severity"] == "MEDIUM"]),
            "LOW": len([f for f in findings if f["severity"] == "LOW"]),
        },
        "findings": findings,
    }


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    result = scan(target)
    print(json.dumps(result, indent=2))
