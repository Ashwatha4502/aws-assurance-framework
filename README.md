# ASCAF — AWS Security Control Assurance Framework

**Automated security control validation across AWS environments, mapped to NIST CSF, SOC 2 TSC, and CIS AWS Foundations Benchmark v2.0.**

ASCAF audits an AWS account's security posture the way an assurance engagement does: select controls, collect configuration evidence via the AWS APIs, test each control to a PASS/FAIL result with supporting evidence, map findings to compliance frameworks, and package everything into an auditor-ready report. It runs in a no-credentials demo mode or against a live account with read-only permissions.

---

## What it audits

| Service | Controls checked |
|---|---|
| **IAM** | Root access keys, MFA enforcement, overpermissive policies, password policy, key rotation, CloudWatch root-login alerts |
| **S3** | Block Public Access, server-side encryption, versioning, access logging, cross-account bucket policies |
| **CloudTrail** | Multi-region trail, log file validation, trail bucket exposure, KMS encryption, CloudWatch integration |
| **Security Groups** | SSH/RDP open to the internet, all-traffic rules, database port exposure, unused groups, VPC Flow Logs |

Every finding maps to specific control IDs in **NIST CSF**, **SOC 2 Trust Services Criteria** (CC6.x, CC7.x, A1.x), and **CIS AWS Foundations Benchmark v2.0** — the mapping lives in one place, [`utils/framework_mapper.py`](utils/framework_mapper.py), so a control is defined once and flows to the dashboard, the evidence package, and the PDF.

## Scoring

Findings are severity-weighted (CRITICAL×10, HIGH×5, MEDIUM×2, LOW×1) into an A–F letter grade, so one exposed database port can't be averaged away by fifty passing low-severity checks. Weights are in [`utils/scoring.py`](utils/scoring.py).

---

## Setup

```bash
pip install -r requirements.txt
streamlit run app.py
```

**Demo mode** runs immediately with simulated findings — no AWS credentials needed.
**Live mode** connects to a real account. Create an IAM user or role with only the read-only permissions below (least privilege — the auditor can never modify what it audits):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:ListAttachedUserPolicies",
        "iam:ListUserPolicies",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketPolicy",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Outputs

- **Interactive dashboard** — filter findings by severity, service, or keyword
- **Evidence package** — structured JSON suitable for auditor submission, one evidence object per control test
- **PDF report** — executive summary, finding details with framework mappings, and a remediation roadmap (ReportLab)

## Architecture

```
aws-assurance-framework/
├── app.py                        # Streamlit dashboard (entry point)
├── auditors/
│   ├── iam_auditor.py
│   ├── s3_auditor.py
│   ├── cloudtrail_auditor.py
│   └── sg_auditor.py
├── reports/
│   └── pdf_generator.py          # PDF evidence package generator
├── utils/
│   ├── framework_mapper.py       # NIST CSF / SOC 2 / CIS control mapping (single source of truth)
│   └── scoring.py                # Weighted severity scoring & grade calculation
└── requirements.txt
```

## Known limitations

- Coverage is four services; a production CSPM would extend to KMS, RDS, Lambda, and GuardDuty findings.
- Checks are point-in-time; continuous monitoring would require scheduled runs and drift comparison.
- Demo-mode findings are simulated for illustration and labeled as such in the report.

---

## Author

**Ashwatha Narayan Raman**
MS Cybersecurity, Northeastern University
[LinkedIn](https://linkedin.com/in/ashwathanarayan) · raman.as@northeastern.edu

Related: [A-ACAF](https://github.com/Ashwatha4502/a-acaf-agent-assurance) applies the same evidence-based assurance approach to deployed AI agents.
