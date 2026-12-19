python
import argparse
import hashlib
import json
from datetime import datetime, timezone
from auditor.checks_network import audit_security_groups
from auditor.checks_iam import audit_iam_security
from auditor.checks_storage import audit_s3_storage

def generate_audit_report(findings: list[dict], region: str, mode: str, output_file: str) -> str:
    """Builds a structured compliance report with a SHA-256 integrity checksum."""
    timestamp = datetime.now(timezone.utc).isoformat()

    report_payload = {
        "metadata": {
            "tool": "Cloud Compliance Auditor (NIST CSF 2.0 & SOC 2)",
            "author": "Gilson Freitas de Souza Melo",
            "timestamp_utc": timestamp,
            "target_region": region,
            "execution_mode": mode,
            "total_findings": len(findings),
        },
        "findings": findings,
    }

    serialized_data = json.dumps(report_payload, indent=4)
    sha256_hash = hashlib.sha256(serialized_data.encode("utf-8")).hexdigest()
    report_payload["metadata"]["integrity_sha256"] = sha256_hash

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report_payload, f, indent=4)

    return sha256_hash

def main():
    parser = argparse.ArgumentParser(
        description="Automated Cloud Compliance Auditor mapped to NIST CSF 2.0 and SOC 2."
    )
    parser.add_argument(
        "--region",
        default="us-east-1",
        help="AWS region to audit (default: us-east-1)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in offline simulation mode with sample cloud misconfigurations",
    )
    parser.add_argument(
        "--output",
        default="nist_compliance_report.json",
        help="Output JSON report filename (default: nist_compliance_report.json)",
    )

    args = parser.parse_args()
    mode = "SIMULATION_DEMO" if args.demo else "LIVE_AWS_API"

    print("=" * 70)
    print(" 🛡️  CLOUD COMPLIANCE AUDITOR — NIST CSF 2.0 & SOC 2")
    print("=" * 70)
    print(f"[*] Mode   : {mode}")
    print(f"[*] Region : {args.region}")

    print("[*] Running network perimeter checks (NET-001)...")
    network_findings = audit_security_groups(region_name=args.region, demo_mode=args.demo)

    print("[*] Running IAM identity & credential checks (IAM-001, IAM-002)...")
    iam_findings = audit_iam_security(demo_mode=args.demo)

    print("[*] Running S3 storage & encryption checks (STR-001)...")
    storage_findings = audit_s3_storage(demo_mode=args.demo)

    all_findings = network_findings + iam_findings + storage_findings
    sha256_checksum = generate_audit_report(
        findings=all_findings,
        region=args.region,
        mode=mode,
        output_file=args.output,
    )

    print(f"[!] Total findings detected : {len(all_findings)}")
    for item in all_findings:
        detail = item.get("issue") or f"Port {item.get('exposed_port')} ({item.get('service')})"
        print(
            f"    - [{item['severity']}] {item['check_id']} | {item['resource_id']} "
            f"| {detail} -> {item['nist_csf_2_0'][:8]}"
        )

    print(f"[+] Report saved to         : {args.output}")
    print(f"[+] SHA-256 Checksum        : {sha256_checksum}")
    print("=" * 70)

if __name__ == "__main__":
    main()
