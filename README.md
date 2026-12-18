#markdown
# Cloud Compliance Auditor (NIST CSF 2.0 & SOC 2) 🛡️☁️

![Python](https://shields.io)
![AWS](https://shields.io)
![Compliance](https://shields.io)
![License](https://shields.io)

An automated **Compliance-as-Code** auditing engine written in Python that inspects cloud infrastructure configurations, identifies high-risk security misconfigurations, and maps technical findings directly to **NIST Cybersecurity Framework (CSF) 2.0** and **SOC 2 Type II** controls.

---

## 📌 Problem Statement

Cloud misconfigurations—such as publicly exposed storage buckets, overly permissive Security Groups (`0.0.0.0/0`), and unmanaged Identity and Access Management (IAM) credentials—remain the leading cause of enterprise data breaches. Meanwhile, organizations face a persistent operational gap between **technical cloud engineering** and **regulatory compliance auditing**.

This project bridges that gap by automating continuous security posture assessments and translating raw infrastructure telemetry into actionable, audit-ready compliance reports for both security engineers and executive leadership.

---

## 🏗️ Architecture & Workflow

```text
+-----------------------+       +-------------------------+       +--------------------------+

|   Cloud Environment   | ----> |  Python Audit Engine    | ----> |  Compliance & Risk Map   |
|  (AWS SDK / Boto3)    |       |  (IAM, S3, VPC, EC2)    |       | (NIST CSF 2.0 / SOC 2)   |
+-----------------------+       +-------------------------+       +--------------------------+
                                                                               |
                                                                               v
                                                                  +--------------------------+

                                                                  |  Executive & Tech Output |
                                                                  |   (JSON / CSV / HTML)    |
                                                                  +--------------------------+
```

1. **Telemetry Collection:** Connects securely to cloud APIs using read-only IAM credentials (`boto3`).
2. **Policy Evaluation Engine:** Evaluates live resource states against hardened Zero-Trust security baselines.
3. **Regulatory Mapping:** Cross-references every failed check with specific NIST CSF 2.0 subcategories (e.g., `PR.AA-01`, `PR.DS-01`) and SOC 2 Trust Services Criteria (`CC6.1`, `CC6.6`).
4. **Evidence Generation:** Exports timestamped, SHA-256 hashed audit reports suitable for compliance evidence and forensic chain-of-custody records.

---

## 🔍 Core Security Checks Implemented

| Check ID | Cloud Service | Security Rule Audited | NIST CSF 2.0 | SOC 2 | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `IAM-001` | AWS IAM | Enforce MFA on all root and privileged IAM users | `PR.AA-01` | `CC6.1` | **CRITICAL** |
| `IAM-002` | AWS IAM | Identify access keys older than 90 days | `PR.AA-03` | `CC6.2` | **HIGH** |
| `NET-001` | AWS VPC / EC2 | Detect Security Groups allowing SSH/RDP (`22`/`3389`) from `0.0.0.0/0` | `PR.IR-01` | `CC6.6` | **CRITICAL** |
| `STR-001` | AWS S3 | Verify Block Public Access and default server-side encryption (SSE) | `PR.DS-01` | `CC6.7` | **HIGH** |
| `LOG-001` | AWS CloudTrail | Ensure multi-region audit logging is active and log file validation is enabled | `DE.CM-01` | `CC7.2` | **HIGH** |

---

## 📂 Repository Structure

```text
cloud-compliance-auditor-nist/
├── auditor/
│   ├── __init__.py
│   ├── aws_connector.py       # Read-only Boto3 session & credential handler
│   ├── checks_iam.py          # Identity & Access Management compliance checks
│   ├── checks_network.py      # VPC, Security Groups & perimeter hardening checks
│   ├── checks_storage.py      # S3 encryption & public exposure checks
│   └── report_generator.py    # JSON/CSV/HTML report builder with SHA-256 integrity hash
├── mappings/
│   └── nist_soc2_controls.json # Regulatory control definitions & remediation guidance
├── tests/
│   └── test_checks.py         # Unit tests using mocked cloud responses (Moto)
├── .env.example               # Template for environment variables (never commit real keys)
├── .gitignore
├── requirements.txt
└── main.py                    # CLI entry point
```

---

## 🚀 Getting Started

### Prerequisites
* Python 3.11 or higher
* An AWS account with a **Read-Only IAM Policy** (`SecurityAudit` managed policy recommended)

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd cloud-compliance-auditor-nist
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment credentials:**
   ```bash
   cp .env.example .env
   # Edit .env with your read-only AWS profile or credentials
   ```

### Usage

Run a full compliance audit and export the report:

```bash
python main.py --profile audit-readonly --region us-east-1 --output report_nist_audit.html
```

---

## 🛡️ Security & Ethical Design Principles

* **Principle of Least Privilege:** Designed exclusively for read-only auditing (`Describe*`, `Get*`, `List*` API calls); makes zero state-altering modifications to production workloads.
* **Zero Hardcoded Secrets:** Strictly relies on environment variables or temporary IAM roles (`STS`).
* **Evidentiary Integrity:** Every generated audit artifact includes a cryptographic `SHA-256` checksum to guarantee report non-repudiation during internal or external audits.

---

## 🗺️ Roadmap

* [x] Core AWS IAM, VPC Security Group, and S3 compliance checks
* [x] NIST CSF 2.0 & SOC 2 control mapping engine
* [ ] Multi-cloud expansion: Google Cloud Platform (GCP) IAM & Firewall rules
* [ ] Automated remediation playbooks (opt-in dry-run mode)
* [ ] CI/CD integration via GitHub Actions

---

## 👤 Author

**Gilson Freitas de Souza Melo**
*Network & Cloud Security Architect | MBA Candidate in Computer Network Engineering, Cloud & AI | LL.B.*
* 20+ years of experience in enterprise network infrastructure, server administration, and technology-assisted security investigations.
** Connect on [LinkedIn](https://www.linkedin.com/in/gilson-freitas-de-souza-melo-53528a399/)

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details. -cloud-compliance-auditor-nist
