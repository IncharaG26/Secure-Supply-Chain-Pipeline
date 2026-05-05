"""
risk_engine/risk.py

Parses an OWASP Dependency-Check JSON report and computes a risk score.

Scoring:
  CRITICAL / HIGH  → +10 per vulnerability
  MEDIUM           → +5  per vulnerability
  LOW              → +1  per vulnerability

Decision:
  score > 15  → BLOCK   (pipeline fails)
  score > 5   → WARNING (pipeline continues with alert)
  else        → SAFE
"""

import json
import sys
import os


SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 1,
}


def load_report(path: str) -> dict:
    if not os.path.exists(path):
        print(f"[ERROR] Report file not found: {path}")
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def compute_risk(report: dict) -> tuple[int, list[dict]]:
    """Return (total_score, list of finding summaries)."""
    findings = []
    score = 0

    dependencies = report.get("dependencies", [])
    for dep in dependencies:
        vulns = dep.get("vulnerabilities", [])
        for vuln in vulns:
            severity = vuln.get("severity", "LOW").upper()
            weight = SEVERITY_WEIGHTS.get(severity, 1)
            score += weight
            findings.append({
                "dependency": dep.get("fileName", "unknown"),
                "cve": vuln.get("name", "N/A"),
                "severity": severity,
                "score_added": weight,
                "description": vuln.get("description", "")[:120],
            })

    return score, findings


def decide(score: int) -> tuple[str, int]:
    """Returns (decision_label, exit_code)."""
    if score > 15:
        return "BLOCK", 1
    if score > 5:
        return "WARNING", 0
    return "SAFE", 0


def print_report(score: int, findings: list[dict], decision: str) -> None:
    print("=" * 60)
    print("  SECURE SUPPLY CHAIN — RISK REPORT")
    print("=" * 60)

    if not findings:
        print("  No vulnerabilities found.")
    else:
        print(f"  {'Dependency':<30} {'CVE':<20} {'Sev':<8} {'Pts'}")
        print(f"  {'-'*30} {'-'*20} {'-'*8} {'-'*4}")
        for f in findings:
            dep = f["dependency"][:29]
            cve = f["cve"][:19]
            sev = f["severity"][:7]
            pts = f["score_added"]
            print(f"  {dep:<30} {cve:<20} {sev:<8} +{pts}")

    print()
    print(f"  Total Risk Score : {score}")
    print(f"  Decision         : {decision}")
    print("=" * 60)

    if decision == "BLOCK":
        print("  ❌  Pipeline BLOCKED — risk score exceeds threshold (>15).")
    elif decision == "WARNING":
        print("  ⚠️   WARNING — moderate risk detected (score 6–15).")
    else:
        print("  ✅  SAFE — risk within acceptable limits.")
    print("=" * 60)


def main():
    report_path = sys.argv[1] if len(sys.argv) > 1 else "reports/dependency-check-report.json"

    print(f"[*] Loading report: {report_path}")
    report = load_report(report_path)

    score, findings = compute_risk(report)
    decision, exit_code = decide(score)

    print_report(score, findings, decision)

    # Write a machine-readable summary for CI artifacts
    summary = {
        "risk_score": score,
        "decision": decision,
        "total_vulnerabilities": len(findings),
        "findings": findings,
    }
    os.makedirs("reports", exist_ok=True)
    summary_path = "reports/risk-summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"[*] Risk summary written to {summary_path}")

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
