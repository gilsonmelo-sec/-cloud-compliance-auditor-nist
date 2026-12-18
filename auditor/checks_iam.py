python
from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError, NoCredentialsError

MAX_KEY_AGE_DAYS = 90


def audit_iam_security(demo_mode: bool = False) -> list[dict]:
    """
    Audits AWS IAM users for:
    - IAM-001: Missing Multi-Factor Authentication (MFA)
    - IAM-002: Active Access Keys older than 90 days
    Maps findings to NIST CSF 2.0 and SOC 2 Type II controls.
    """
    if demo_mode:
        return _get_simulated_iam_findings()

    findings = []
    try:
        iam_client = boto3.client("iam")
        paginator = iam_client.get_paginator("list_users")

        for page in paginator.paginate():
            for user in page.get("Users", []):
                username = user.get("UserName", "Unknown")

                # Check IAM-001: MFA Enforcement
                mfa_devices = iam_client.list_mfa_devices(UserName=username).get(
                    "MFADevices", []
                )
                if not mfa_devices:
                    findings.append(
                        _build_mfa_finding(username=username)
                    )

                # Check IAM-002: Access Key Rotation (> 90 days)
                access_keys = iam_client.list_access_keys(UserName=username).get(
                    "AccessKeyMetadata", []
                )
                now = datetime.now(timezone.utc)
                for key in access_keys:
                    if key.get("Status") == "Active":
                        create_date = key.get("CreateDate")
                        key_id = key.get("AccessKeyId", "Unknown")
                        age_days = (now - create_date).days

                        if age_days > MAX_KEY_AGE_DAYS:
                            findings.append(
                                _build_key_age_finding(
                                    username=username,
                                    key_id=key_id,
                                    age_days=age_days,
                                )
                            )

    except NoCredentialsError:
        raise RuntimeError(
            "AWS credentials not found. Configure AWS CLI or run with --demo flag."
        )
    except ClientError as e:
        raise RuntimeError(f"AWS API Error during IAM audit: {e}")

    return findings


def _build_mfa_finding(username: str) -> dict:
    return {
        "check_id": "IAM-001",
        "resource_id": f"IAM User: {username}",
        "issue": "Multi-Factor Authentication (MFA) is not enabled",
        "severity": "CRITICAL",
        "nist_csf_2_0": "PR.AA-01 (Identities and credentials for authorized users are managed)",
        "soc_2": "CC6.1 (Logical access security over protected information assets)",
        "remediation": f"Enforce virtual or hardware MFA device assignment for IAM user '{username}' immediately.",
    }


def _build_key_age_finding(username: str, key_id: str, age_days: int) -> dict:
    return {
        "check_id": "IAM-002",
        "resource_id": f"IAM User: {username} | Key: {key_id}",
        "issue": f"Active programmatic access key is {age_days} days old (exceeds {MAX_KEY_AGE_DAYS}-day policy)",
        "severity": "HIGH",
        "nist_csf_2_0": "PR.AA-03 (Users, services, and hardware are authenticated)",
        "soc_2": "CC6.2 (Prior to issuing system credentials, registration and authorization are required)",
        "remediation": f"Rotate access key '{key_id}' for user '{username}' and migrate workloads to temporary IAM Roles (STS).",
    }


def _get_simulated_iam_findings() -> list[dict]:
    """Returns realistic simulated IAM findings for offline testing."""
    return [
        _build_mfa_finding(username="admin-infra-legacy"),
        _build_key_age_finding(
            username="svc-backup-automation",
            key_id="AKIAIOSFODNN7EXAMPLE",
            age_days=184,
        ),
    ]
