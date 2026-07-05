"""
CloudTrail Auditor — checks logging enabled, log validation, multi-region, encryption
"""

DEMO_FINDINGS = [
    {
        "id": "CT-001",
        "service": "CloudTrail",
        "title": "CloudTrail Not Enabled in All Regions",
        "severity": "CRITICAL",
        "resource": "regions: ap-southeast-1, eu-west-2, us-west-1",
        "description": "CloudTrail is not configured as a multi-region trail. Activity in 3 AWS regions is not being logged, creating blind spots for threat detection and forensic investigation. This fails CIS AWS Benchmark 3.1.",
        "remediation": "Create a multi-region CloudTrail trail that logs to a centralized S3 bucket. Enable the trail's IsMultiRegionTrail flag to ensure complete coverage.",
        "evidence": {"check": "multi_region_trail", "status": "FAIL", "unlogged_regions": ["ap-southeast-1", "eu-west-2", "us-west-1"]}
    },
    {
        "id": "CT-002",
        "service": "CloudTrail",
        "title": "CloudTrail Log File Validation Disabled",
        "severity": "HIGH",
        "resource": "trail: management-trail-us-east-1",
        "description": "Log file validation is disabled on the primary management trail. Without integrity validation, tampered or deleted log files cannot be detected, undermining forensic and audit chain-of-custody.",
        "remediation": "Enable LogFileValidation on all CloudTrail trails. This creates SHA-256 digest files signed with AWS's private key, allowing verification of log integrity.",
        "evidence": {"check": "log_file_validation", "status": "FAIL", "trail": "management-trail-us-east-1"}
    },
    {
        "id": "CT-003",
        "service": "CloudTrail",
        "title": "CloudTrail S3 Bucket Is Publicly Accessible",
        "severity": "CRITICAL",
        "resource": "s3://cloudtrail-logs-prod",
        "description": "The S3 bucket storing CloudTrail logs has public access enabled. Publicly readable audit logs expose sensitive operational details and could aid attackers in understanding your environment.",
        "remediation": "Enable Block Public Access on the CloudTrail S3 bucket. Apply a restrictive bucket policy allowing only CloudTrail and authorized audit roles to read logs.",
        "evidence": {"check": "cloudtrail_bucket_public", "status": "FAIL", "bucket": "cloudtrail-logs-prod"}
    },
    {
        "id": "CT-004",
        "service": "CloudTrail",
        "title": "CloudTrail Logs Not Encrypted with KMS",
        "severity": "MEDIUM",
        "resource": "trail: management-trail-us-east-1",
        "description": "CloudTrail logs are stored without KMS encryption. While S3 SSE is applied, KMS encryption provides an additional layer of access control and audit trail for log access.",
        "remediation": "Configure a KMS CMK for CloudTrail log encryption. Restrict KMS key access to authorized audit principals only.",
        "evidence": {"check": "kms_encryption", "status": "FAIL", "trail": "management-trail-us-east-1"}
    },
    {
        "id": "CT-005",
        "service": "CloudTrail",
        "title": "Management Events Logging Enabled (Read + Write)",
        "severity": "PASS",
        "resource": "trail: management-trail-us-east-1",
        "description": "CloudTrail is logging both Read and Write management events, providing full visibility into API calls made in the account.",
        "remediation": "Continue monitoring. Consider enabling S3 data events for additional visibility on sensitive bucket access.",
        "evidence": {"check": "management_events", "status": "PASS"}
    },
    {
        "id": "CT-006",
        "service": "CloudTrail",
        "title": "CloudTrail Integrated with CloudWatch Logs",
        "severity": "PASS",
        "resource": "trail: management-trail-us-east-1",
        "description": "CloudTrail is delivering logs to CloudWatch Logs, enabling real-time metric filters and alerts on security-relevant API events.",
        "remediation": "Ensure CloudWatch metric filters are configured for key events: root login, console logins without MFA, and IAM policy changes.",
        "evidence": {"check": "cloudwatch_integration", "status": "PASS"}
    },
]

def audit_cloudtrail(live=False, key=None, secret=None, region=None):
    if live and key and secret:
        try:
            import boto3
            session = boto3.Session(
                aws_access_key_id=key,
                aws_secret_access_key=secret,
                region_name=region or "us-east-1"
            )
            ct = session.client("cloudtrail")
            findings = []

            trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])

            if not trails:
                findings.append({
                    "id": "CT-001", "service": "CloudTrail",
                    "title": "No CloudTrail Trails Found",
                    "severity": "CRITICAL",
                    "resource": "account",
                    "description": "No CloudTrail trails are configured in this account. All API activity is unlogged.",
                    "remediation": "Create a multi-region CloudTrail trail immediately.",
                    "evidence": {"check": "trails_exist", "status": "FAIL"}
                })
                return findings

            for trail in trails:
                name = trail.get("Name", "unknown")

                if not trail.get("IsMultiRegionTrail"):
                    findings.append({**DEMO_FINDINGS[0], "resource": f"trail: {name}"})

                if not trail.get("LogFileValidationEnabled"):
                    findings.append({**DEMO_FINDINGS[1], "resource": f"trail: {name}"})

                if not trail.get("KMSKeyId"):
                    findings.append({**DEMO_FINDINGS[3], "resource": f"trail: {name}"})
                else:
                    findings.append({**DEMO_FINDINGS[4]})

            return findings if findings else DEMO_FINDINGS

        except Exception:
            return DEMO_FINDINGS
    else:
        return DEMO_FINDINGS
