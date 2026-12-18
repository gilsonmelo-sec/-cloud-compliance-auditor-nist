python
import boto3
from botocore.exceptions import BotoCoreError, ClientError


def audit_security_groups(region: str = "us-east-1", demo_mode: bool = False) -> list[dict]:
    """
    Audits AWS VPC Security Groups for unrestricted inbound access (0.0.0.0/0)
    on critical administrative ports (SSH: 22, RDP: 3389).
    Maps findings to NIST CSF 2.0 (PR.IR-01) and SOC 2 (CC6.6).
    """
    findings = []
    critical_ports = {22: "SSH", 3389: "RDP"}

    if demo_mode:
        # Simulated AWS Security Groups response for offline testing and portfolio demonstration
        security_groups = [
            {
                "GroupId": "sg-0a1b2c3d4e5f00001",
                "GroupName": "prod-web-server-sg",
                "IpPermissions": [
                    {
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                    {
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                ],
            },
            {
                "GroupId": "sg-0a1b2c3d4e5f00002",
                "GroupName": "corp-windows-bastion-sg",
                "IpPermissions": [
                    {
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ],
            },
        ]
    else:
        try:
            ec2 = boto3.client("ec2", region_name=region)
            response = ec2.describe_security_groups()
            security_groups = response.get("SecurityGroups", [])
        except (BotoCoreError, ClientError) as error:
            return [{"error": f"AWS API Connection Error: {str(error)}"}]

    for sg in security_groups:
        sg_id = sg.get("GroupId", "Unknown")
        sg_name = sg.get("GroupName", "Unnamed")

        for rule in sg.get("IpPermissions", []):
            from_port = rule.get("FromPort")
            to_port = rule.get("ToPort")
            ip_ranges = rule.get("IpRanges", [])

            if from_port is None or to_port is None:
                continue

            for ip_range in ip_ranges:
                cidr = ip_range.get("CidrIp", "")
                if cidr == "0.0.0.0/0":
                    for port, service in critical_ports.items():
                        if from_port <= port <= to_port:
                            findings.append({
                                "check_id": "NET-001",
                                "severity": "CRITICAL",
                                "resource_id": f"{sg_id} ({sg_name})",
                                "issue": f"Unrestricted inbound {service} access (Port {port}) open to 0.0.0.0/0",
                                "nist_csf_2_0": "PR.IR-01 (Networks & Environments Protected)",
                                "soc2_criteria": "CC6.6 (Logical Access Boundary Protection)",
                                "remediation": f"Restrict Port {port} ingress strictly to corporate VPN CIDR or AWS Systems Manager Session Manager.",
                            })

    return findings
