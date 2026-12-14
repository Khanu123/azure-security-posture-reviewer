# Azure Security Posture Reviewer

[![CI](https://github.com/Khanu123/azure-security-posture-reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/Khanu123/azure-security-posture-reviewer/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-green)

Azure Security Posture Reviewer is a defensive cloud security project that reviews safe exported Azure resource data for common misconfigurations.

## Screenshot

![Azure Security Posture Reviewer findings preview](docs/screenshots/report-preview.png)

It focuses on entry-level cloud security analyst skills:

- Reviewing storage account exposure.
- Checking network security group rules.
- Identifying risky public IP and management access patterns.
- Reviewing Key Vault soft-delete and purge protection.
- Producing clear remediation guidance.
- Testing posture checks against synthetic data.

## Checks Included

| Check | Risk |
| --- | --- |
| Public blob access enabled | Data exposure |
| Storage account missing secure transfer | Insecure transport |
| NSG allows SSH/RDP from internet | Management exposure |
| Key Vault purge protection disabled | Weak recovery and ransomware resilience |
| Public IP on sensitive workload | Increased attack surface |

## Quick Start

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e .
python -m azure_security_posture_reviewer.reviewer
python -m unittest discover -s tests -v
```

## Example Output

```text
HIGH storage-prod Public blob access is enabled
HIGH nsg-web SSH/RDP is open to the internet
MEDIUM kv-prod Key Vault purge protection is disabled
```

## Responsible Use

This project reviews provided JSON exports only. It does not connect to live Azure subscriptions, change cloud resources, or perform intrusive testing.

