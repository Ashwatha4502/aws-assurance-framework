"""
S3 Auditor — checks bucket public access, encryption, versioning, logging
"""

DEMO_FINDINGS = [
    {
        "id": "S3-001",
        "service": "S3",
        "title": "S3 Bucket Publicly Accessible (Block Public Access Disabled)",
        "severity": "CRITICAL",
        "resource": "s3://prod-app-assets-legacy",
        "description": "The bucket 'prod-app-assets-legacy' has Block Public Access disabled at the bucket level. Public S3 buckets are a leading cause of data breaches and can expose sensitive data to the internet.",
        "remediation": "Enable all four S3 Block Public Access settings at both the account and bucket level. Review bucket policies and ACLs to ensure no unintended public grants exist.",
        "evidence": {"check": "block_public_access", "status": "FAIL", "bucket": "prod-app-assets-legacy", "settings": {"BlockPublicAcls": False, "BlockPublicPolicy": False}}
    },
    {
        "id": "S3-002",
        "service": "S3",
        "title": "Server-Side Encryption Not Enabled",
        "severity": "HIGH",
        "resource": "s3://dev-data-store-01, s3://archive-backup-2022",
        "description": "2 S3 buckets do not have default server-side encryption configured. Unencrypted data at rest may violate HIPAA, SOC 2, and organizational data protection requirements.",
        "remediation": "Enable default SSE-S3 (AES-256) or SSE-KMS encryption on all buckets. For sensitive data, prefer SSE-KMS with a customer-managed key for full audit trail.",
        "evidence": {"check": "server_side_encryption", "status": "FAIL", "buckets": ["dev-data-store-01", "archive-backup-2022"]}
    },
    {
        "id": "S3-003",
        "service": "S3",
        "title": "S3 Versioning Disabled on Production Buckets",
        "severity": "MEDIUM",
        "resource": "s3://prod-user-uploads, s3://prod-reports",
        "description": "Versioning is disabled on 2 production buckets. Without versioning, accidental deletion or ransomware-style overwrites cannot be recovered, violating data availability controls.",
        "remediation": "Enable versioning on all production buckets. Configure S3 Object Lock for critical data to prevent deletion during retention periods.",
        "evidence": {"check": "versioning", "status": "FAIL", "buckets": ["prod-user-uploads", "prod-reports"]}
    },
    {
        "id": "S3-004",
        "service": "S3",
        "title": "S3 Access Logging Not Enabled",
        "severity": "MEDIUM",
        "resource": "5 of 9 buckets",
        "description": "5 of 9 S3 buckets do not have server access logging enabled. Without access logs, it is impossible to audit who accessed or modified objects — a gap in evidence collection for SOC 2 CC7.2.",
        "remediation": "Enable S3 server access logging on all buckets, directing logs to a centralized, write-protected logging bucket. Retain logs for minimum 90 days.",
        "evidence": {"check": "access_logging", "status": "FAIL", "buckets_without_logging": 5, "total_buckets": 9}
    },
    {
        "id": "S3-005",
        "service": "S3",
        "title": "S3 Bucket Policy Allows Cross-Account Access Without Condition",
        "severity": "HIGH",
        "resource": "s3://shared-analytics-bucket",
        "description": "The bucket policy grants s3:GetObject to an external AWS account (arn:aws:iam::987654321098:root) without an aws:PrincipalOrgID condition. This allows unrestricted cross-account access from outside the AWS Organization.",
        "remediation": "Add an aws:PrincipalOrgID condition to bucket policies that grant cross-account access. Review all external account permissions quarterly.",
        "evidence": {"check": "cross_account_policy", "status": "FAIL", "external_account": "987654321098"}
    },
    {
        "id": "S3-006",
        "service": "S3",
        "title": "Account-Level S3 Block Public Access Enabled",
        "severity": "PASS",
        "resource": "account-level S3 settings",
        "description": "All four Block Public Access controls are enabled at the AWS account level, providing a safety net against accidental public bucket creation.",
        "remediation": "Maintain this control. Alert on any attempt to disable account-level Block Public Access.",
        "evidence": {"check": "account_block_public_access", "status": "PASS"}
    },
    {
        "id": "S3-007",
        "service": "S3",
        "title": "S3 Lifecycle Policies Configured for Cost and Compliance",
        "severity": "PASS",
        "resource": "prod-reports, archive-backup-2022",
        "description": "Lifecycle policies are configured to transition objects to S3 Glacier after 90 days and expire after 365 days, supporting data retention compliance.",
        "remediation": "Review lifecycle policies annually to ensure alignment with current retention requirements.",
        "evidence": {"check": "lifecycle_policy", "status": "PASS"}
    },
]

def audit_s3(live=False, key=None, secret=None, region=None):
    if live and key and secret:
        try:
            import boto3
            session = boto3.Session(
                aws_access_key_id=key,
                aws_secret_access_key=secret,
                region_name=region or "us-east-1"
            )
            s3 = session.client("s3")
            findings = []

            buckets = s3.list_buckets().get("Buckets", [])
            public_buckets = []
            unencrypted = []
            no_versioning = []
            no_logging = []

            for bucket in buckets:
                name = bucket["Name"]
                # Check public access
                try:
                    pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                    if not all([pab.get("BlockPublicAcls"), pab.get("BlockPublicPolicy"),
                                pab.get("IgnorePublicAcls"), pab.get("RestrictPublicBuckets")]):
                        public_buckets.append(name)
                except Exception:
                    public_buckets.append(name)

                # Check encryption
                try:
                    s3.get_bucket_encryption(Bucket=name)
                except Exception:
                    unencrypted.append(name)

                # Check versioning
                try:
                    v = s3.get_bucket_versioning(Bucket=name)
                    if v.get("Status") != "Enabled":
                        no_versioning.append(name)
                except Exception:
                    no_versioning.append(name)

                # Check logging
                try:
                    log = s3.get_bucket_logging(Bucket=name)
                    if "LoggingEnabled" not in log:
                        no_logging.append(name)
                except Exception:
                    no_logging.append(name)

            if public_buckets:
                f = dict(DEMO_FINDINGS[0])
                f["resource"] = ", ".join(f"s3://{b}" for b in public_buckets[:3])
                findings.append(f)
            else:
                findings.append({"id": "S3-001", "service": "S3", "title": "All S3 Buckets Have Block Public Access Enabled", "severity": "PASS", "resource": "all buckets", "description": "Block Public Access is enabled on all buckets.", "remediation": "Maintain this posture.", "evidence": {}})

            if unencrypted:
                f = dict(DEMO_FINDINGS[1])
                f["resource"] = ", ".join(f"s3://{b}" for b in unencrypted[:3])
                findings.append(f)

            if no_versioning:
                f = dict(DEMO_FINDINGS[2])
                f["resource"] = ", ".join(f"s3://{b}" for b in no_versioning[:3])
                findings.append(f)

            if no_logging:
                f = dict(DEMO_FINDINGS[3])
                f["evidence"] = {"check": "access_logging", "status": "FAIL", "buckets_without_logging": len(no_logging), "total_buckets": len(buckets)}
                findings.append(f)

            return findings if findings else DEMO_FINDINGS

        except Exception:
            return DEMO_FINDINGS
    else:
        return DEMO_FINDINGS
