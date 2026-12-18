python
import argparse
import hashlib
import json
from datetime import datetime, timezone
from auditor.checks_network import audit_security_groups


def generate_forensic_report(findings: list[dict], region: str, mode: str) -> dict:
    """
    Builds a structured compliance report with a cryptographic SHA-256 hash
    to preserve audit trail and evidentiary integrity.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    report_payload = {
        "report_metadata": {
            "tool": "Cloud Compliance Auditor (NIST CSF 2.0 & SOC 2)",
            "author": "Gilson Freitas de Souza Melo",
            "timestamp_utc": timestamp,
            "target_region": region,
            "execution_mode": mode,
            "total_findings": len(findings),
        },
        "findings": findings,
    }

    serialized_data = json.dumps(report_payload, sort_keys=True).encode("utf-8")
    report_hash = hashlib.sha256(serialized_data).hexdigest()
    report_payload["report_metadata"]["integrity_sha256"] = report_hash

    return report_payload


def main():
    parser = argparse.ArgumentParser(
        description="Automated Cloud Security & Regulatory Compliance Auditor (NIST CSF 2.0 / SOC 2)"
    )
    parser.add_argument("--region", default="us-east-1", help="Target AWS Region (default: us-east-1)")
    parser.add_argument("--demo", action="store_true", help="Run in offline simulation mode with sample cloud telemetry")
    parser.add_argument("--output", default="nist_compliance_report.json", help="Output JSON report file path")

    args = parser.parse_args()
    mode_label = "DEMO_SIMULATION" if args.demo else "LIVE_AWS_AUDIT"

    print(f"[*] Starting Cloud Compliance Audit [{mode_label}] in region {args.region}...")
    network_findings = audit_security_groups(region=args.region, demo_mode=args.demo)

    report = generate_forensic_report(network_findings, region=args.region, mode=mode_label)

    with open(args.output, "w", encoding="utf-8") as report_file:
        json.dump(report, report_file, indent=4)

    print(f"[+] Audit completed. Total critical findings: {len(network_findings)}")
    print(f"[+] Report saved to: {args.output}")
    print(f"[+] Forensic SHA-256 Checksum: {report['report_metadata']['integrity_sha256']}")


if __name__ == "__main__":
    main()
