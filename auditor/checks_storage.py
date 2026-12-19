python
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

def audit_s3_storage(demo_mode: bool = False) -> list[dict]:
    """
    Audits AWS S3 buckets for missing Block Public Access settings and
    missing default Server-Side Encryption (SSE). Maps findings to NIST CSF 2.0 and SOC 2.
    """
    if demo_mode:
        return _get_simulated_storage_findings()

    findings = []
    try:
        s3_client = boto3.client("s3")
        response = s3_client.list_buckets()

        for bucket in response.get("Buckets", []):
            bucket_name = bucket.get("Name", "Unknown")

            # Check STR-001A: Verify S3 Block Public Access configuration
            try:
                pab = s3_client.get_public_access_block(Bucket=bucket_name)
                config = pab.get("PublicAccessBlockConfiguration", {})
                all_blocked = all([
                    config.get("BlockPublicAcls", False),
                    config.get("IgnorePublicAcls", False),
                    config.get("BlockPublicPolicy", False),
                    config.get("RestrictPublicBuckets", False),
                ])
                if not all_blocked:
                    findings.append(
                        _build_public_access_finding(bucket_name=bucket_name)
                    )
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    findings.append(
                        _build_public_access_finding(bucket_name=bucket_name)
                    )
                else:
                    raise

            # Check STR-001B: Verify Default Server-Side Encryption (SSE)
            try:
                s3_client.get_bucket_encryption(Bucket=bucket_name)
            except ClientError as e:
                if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                    findings.append(
                        _build_encryption_finding(bucket_name=bucket_name)
                    )
                else:
                    raise

    except NoCredentialsError:
        raise RuntimeError(
            "AWS credentials not found. Configure AWS CLI or run with --demo flag."
        )
    except ClientError as e:
        raise RuntimeError(f"AWS API Error during S3 storage audit: {e}")

    return findings

def _build_public_access_finding(bucket_name: str) -> dict:
    return {
        "check_id": "STR-001",
        "resource_id": f"S3 Bucket: {bucket_name}",
        "issue": "S3 Block Public Access is not fully enforced (risk of public data exposure)",
        "severity": "HIGH",
        "nist_csf_2_0": "PR.DS-01 (The confidentiality, integrity, and availability of data-at-rest are protected)",
        "soc_2": "CC6.7 (Transmission, movement, and disposal of information are restricted)",
        "remediation": f"Enable all four S3 Block Public Access settings on bucket '{bucket_name}' immediately.",
    }

def _build_encryption_finding(bucket_name: str) -> dict:
    return {
        "check_id": "STR-001",
        "resource_id": f"S3 Bucket: {bucket_name}",
        "issue": "Default Server-Side Encryption (SSE-S3 or SSE-KMS) is not configured",
        "severity": "HIGH",
        "nist_csf_2_0": "PR.DS-01 (Data-at-rest protection via cryptographic mechanisms)",
        "soc_2": "CC6.1 (Logical access and cryptographic data protection controls)",
        "remediation": f"Configure default SSE-KMS or AES-256 encryption on bucket '{bucket_name}'.",
    }

def _get_simulated_storage_findings() -> list[dict]:
    """Returns realistic simulated S3 findings for offline testing and demonstration."""
    return [
        _build_public_access_finding(bucket_name="corp-financial-backups-2026"),
        _build_encryption_finding(bucket_name="legacy-audit-logs-archive"),
    ]
