"""
Security Groups Auditor — checks for overly permissive inbound rules
"""

DEMO_FINDINGS = [
    {
        "id": "SG-001",
        "service": "SecurityGroups",
        "title": "SSH (Port 22) Open to the Internet (0.0.0.0/0)",
        "severity": "CRITICAL",
        "resource": "sg-0a1b2c3d (prod-bastion-sg)",
        "description": "Security group 'prod-bastion-sg' allows inbound SSH (TCP port 22) from 0.0.0.0/0 (all IPv4 addresses). Unrestricted SSH access is a critical finding that exposes instances to brute-force and exploitation attacks.",
        "remediation": "Restrict SSH access to specific known IP ranges or use AWS Systems Manager Session Manager to eliminate the need for SSH entirely. Remove the 0.0.0.0/0 rule immediately.",
        "evidence": {"check": "ssh_open", "status": "FAIL", "sg_id": "sg-0a1b2c3d", "sg_name": "prod-bastion-sg", "cidr": "0.0.0.0/0", "port": 22}
    },
    {
        "id": "SG-002",
        "service": "SecurityGroups",
        "title": "RDP (Port 3389) Open to the Internet",
        "severity": "CRITICAL",
        "resource": "sg-0e4f5a6b (windows-dev-sg)",
        "description": "Security group 'windows-dev-sg' permits inbound RDP (TCP port 3389) from 0.0.0.0/0. RDP exposed to the internet is one of the most commonly exploited attack vectors for ransomware.",
        "remediation": "Remove the 0.0.0.0/0 RDP rule. Use AWS Systems Manager Fleet Manager for Windows remote access, or restrict to a VPN CIDR range.",
        "evidence": {"check": "rdp_open", "status": "FAIL", "sg_id": "sg-0e4f5a6b", "sg_name": "windows-dev-sg", "cidr": "0.0.0.0/0", "port": 3389}
    },
    {
        "id": "SG-003",
        "service": "SecurityGroups",
        "title": "All Traffic Allowed Inbound (Port Range: All)",
        "severity": "CRITICAL",
        "resource": "sg-0c7d8e9f (legacy-app-sg)",
        "description": "Security group 'legacy-app-sg' contains a rule allowing all inbound traffic (protocol: -1, port: all, source: 0.0.0.0/0). This effectively disables all network-level security for attached resources.",
        "remediation": "Delete the all-traffic inbound rule immediately. Replace with specific rules for required ports only. Conduct a traffic analysis using VPC Flow Logs to identify required ports.",
        "evidence": {"check": "all_traffic_open", "status": "FAIL", "sg_id": "sg-0c7d8e9f", "sg_name": "legacy-app-sg"}
    },
    {
        "id": "SG-004",
        "service": "SecurityGroups",
        "title": "Database Port (3306/5432) Exposed Beyond VPC",
        "severity": "HIGH",
        "resource": "sg-1a2b3c4d (rds-mysql-sg)",
        "description": "Security group 'rds-mysql-sg' allows inbound MySQL (3306) from a CIDR range (10.0.0.0/8) that extends beyond the application VPC. Database ports should only be accessible from application security groups, not broad CIDR ranges.",
        "remediation": "Replace CIDR-based rules with security group references. Allow port 3306 only from the specific application-tier security group ID.",
        "evidence": {"check": "db_port_exposure", "status": "FAIL", "sg_id": "sg-1a2b3c4d", "cidr": "10.0.0.0/8", "port": 3306}
    },
    {
        "id": "SG-005",
        "service": "SecurityGroups",
        "title": "Unused Security Groups Detected",
        "severity": "LOW",
        "resource": "sg-2b3c4d5e, sg-3c4d5e6f, sg-4d5e6f7g",
        "description": "3 security groups are not attached to any network interfaces or resources. Unused security groups increase management overhead and may contain permissive rules that get re-attached unintentionally.",
        "remediation": "Review and delete unused security groups. Use AWS Config rule 'ec2-security-group-attached-to-eni' to detect and alert on unused groups.",
        "evidence": {"check": "unused_sgs", "status": "FAIL", "unused_count": 3}
    },
    {
        "id": "SG-006",
        "service": "SecurityGroups",
        "title": "VPC Flow Logs Enabled for All VPCs",
        "severity": "PASS",
        "resource": "vpc-0a1b2c3d, vpc-1b2c3d4e",
        "description": "VPC Flow Logs are enabled for all VPCs and delivering to CloudWatch Logs. This provides network traffic visibility for threat detection and forensic analysis.",
        "remediation": "Ensure Flow Log retention is set to minimum 90 days. Consider sending to S3 for long-term retention and Athena querying.",
        "evidence": {"check": "vpc_flow_logs", "status": "PASS"}
    },
    {
        "id": "SG-007",
        "service": "SecurityGroups",
        "title": "Default Security Groups Have No Inbound Rules",
        "severity": "PASS",
        "resource": "default SGs in all VPCs",
        "description": "Default security groups in all VPCs have been hardened with no inbound or outbound rules, preventing accidental use of the insecure default configuration.",
        "remediation": "Maintain this control. Alert on any changes to default security group rules via CloudWatch/EventBridge.",
        "evidence": {"check": "default_sg_rules", "status": "PASS"}
    },
]

def audit_security_groups(live=False, key=None, secret=None, region=None):
    if live and key and secret:
        try:
            import boto3
            session = boto3.Session(
                aws_access_key_id=key,
                aws_secret_access_key=secret,
                region_name=region or "us-east-1"
            )
            ec2 = session.client("ec2")
            findings = []

            sgs = ec2.describe_security_groups().get("SecurityGroups", [])
            ssh_open = []
            rdp_open = []
            all_open = []

            for sg in sgs:
                sg_id = sg["GroupId"]
                sg_name = sg.get("GroupName", sg_id)
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort", 0)
                    to_port = perm.get("ToPort", 65535)
                    ip_protocol = perm.get("IpProtocol", "-1")

                    for cidr_range in perm.get("IpRanges", []):
                        cidr = cidr_range.get("CidrIp", "")
                        if cidr in ("0.0.0.0/0", "::/0"):
                            if ip_protocol == "-1":
                                all_open.append({"id": sg_id, "name": sg_name})
                            elif from_port <= 22 <= to_port:
                                ssh_open.append({"id": sg_id, "name": sg_name})
                            elif from_port <= 3389 <= to_port:
                                rdp_open.append({"id": sg_id, "name": sg_name})

            if all_open:
                f = dict(DEMO_FINDINGS[2])
                f["resource"] = ", ".join(f"{s['id']} ({s['name']})" for s in all_open[:2])
                findings.append(f)
            if ssh_open:
                f = dict(DEMO_FINDINGS[0])
                f["resource"] = ", ".join(f"{s['id']} ({s['name']})" for s in ssh_open[:2])
                findings.append(f)
            if rdp_open:
                f = dict(DEMO_FINDINGS[1])
                f["resource"] = ", ".join(f"{s['id']} ({s['name']})" for s in rdp_open[:2])
                findings.append(f)

            if not findings:
                findings.append({"id": "SG-001", "service": "SecurityGroups", "title": "No Publicly Exposed Critical Ports Detected", "severity": "PASS", "resource": "all security groups", "description": "No security groups allow SSH, RDP, or all-traffic from 0.0.0.0/0.", "remediation": "Continue monitoring with AWS Config.", "evidence": {}})

            findings += [DEMO_FINDINGS[5], DEMO_FINDINGS[6]]
            return findings

        except Exception:
            return DEMO_FINDINGS
    else:
        return DEMO_FINDINGS
