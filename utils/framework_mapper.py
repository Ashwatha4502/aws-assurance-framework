"""
Maps audit findings to compliance frameworks: NIST CSF, SOC 2 TSC, CIS AWS Benchmark
"""

FRAMEWORK_MAPPING = {
    "IAM-001": {
        "NIST CSF": ["PR.AC-1", "PR.AC-4"],
        "SOC 2": ["CC6.1", "CC6.3"],
        "CIS AWS": ["1.4", "1.7"]
    },
    "IAM-002": {
        "NIST CSF": ["PR.AC-7", "PR.AC-1"],
        "SOC 2": ["CC6.1", "CC6.3"],
        "CIS AWS": ["1.10", "1.14"]
    },
    "IAM-003": {
        "NIST CSF": ["PR.AC-4", "PR.AC-6"],
        "SOC 2": ["CC6.3", "CC6.6"],
        "CIS AWS": ["1.16"]
    },
    "IAM-004": {
        "NIST CSF": ["PR.AC-1"],
        "SOC 2": ["CC6.1"],
        "CIS AWS": ["1.8", "1.9", "1.11"]
    },
    "IAM-005": {
        "NIST CSF": ["PR.AC-1", "PR.MA-2"],
        "SOC 2": ["CC6.1"],
        "CIS AWS": ["1.14"]
    },
    "IAM-006": {
        "NIST CSF": ["DE.AE-3", "DE.CM-3"],
        "SOC 2": ["CC7.2", "CC7.3"],
        "CIS AWS": ["1.7", "4.3"]
    },
    "IAM-007": {"NIST CSF": ["PR.AC-7"], "SOC 2": ["CC6.1"], "CIS AWS": ["1.10"]},
    "IAM-008": {"NIST CSF": ["PR.AC-4"], "SOC 2": ["CC6.3"], "CIS AWS": ["1.18"]},

    "S3-001": {
        "NIST CSF": ["PR.DS-1", "PR.AC-3"],
        "SOC 2": ["CC6.1", "CC6.6"],
        "CIS AWS": ["2.1.2", "2.1.5"]
    },
    "S3-002": {
        "NIST CSF": ["PR.DS-1"],
        "SOC 2": ["CC6.1"],
        "CIS AWS": ["2.1.1"]
    },
    "S3-003": {
        "NIST CSF": ["PR.DS-1", "PR.IP-4"],
        "SOC 2": ["A1.2", "CC9.1"],
        "CIS AWS": ["2.1.3"]
    },
    "S3-004": {
        "NIST CSF": ["DE.AE-3", "PR.PT-1"],
        "SOC 2": ["CC7.2", "CC7.3"],
        "CIS AWS": ["2.1.4"]
    },
    "S3-005": {
        "NIST CSF": ["PR.AC-3", "PR.AC-4"],
        "SOC 2": ["CC6.6", "CC6.1"],
        "CIS AWS": ["2.1.5"]
    },
    "S3-006": {"NIST CSF": ["PR.DS-1"], "SOC 2": ["CC6.1"], "CIS AWS": ["2.1.5"]},
    "S3-007": {"NIST CSF": ["PR.IP-4"], "SOC 2": ["A1.2"], "CIS AWS": ["2.1.3"]},

    "CT-001": {
        "NIST CSF": ["DE.AE-3", "PR.PT-1", "DE.CM-3"],
        "SOC 2": ["CC7.2", "CC7.3"],
        "CIS AWS": ["3.1"]
    },
    "CT-002": {
        "NIST CSF": ["PR.PT-1", "DE.CM-3"],
        "SOC 2": ["CC7.2"],
        "CIS AWS": ["3.2"]
    },
    "CT-003": {
        "NIST CSF": ["PR.PT-1", "PR.DS-1"],
        "SOC 2": ["CC7.2", "CC6.1"],
        "CIS AWS": ["3.6"]
    },
    "CT-004": {
        "NIST CSF": ["PR.DS-1"],
        "SOC 2": ["CC6.1"],
        "CIS AWS": ["3.7"]
    },
    "CT-005": {"NIST CSF": ["DE.AE-3"], "SOC 2": ["CC7.2"], "CIS AWS": ["3.1"]},
    "CT-006": {"NIST CSF": ["DE.CM-3"], "SOC 2": ["CC7.2"], "CIS AWS": ["3.4"]},

    "SG-001": {
        "NIST CSF": ["PR.AC-3", "PR.PT-3"],
        "SOC 2": ["CC6.6", "CC6.1"],
        "CIS AWS": ["5.2"]
    },
    "SG-002": {
        "NIST CSF": ["PR.AC-3", "PR.PT-3"],
        "SOC 2": ["CC6.6"],
        "CIS AWS": ["5.3"]
    },
    "SG-003": {
        "NIST CSF": ["PR.AC-3", "PR.PT-3"],
        "SOC 2": ["CC6.6", "CC6.1"],
        "CIS AWS": ["5.1"]
    },
    "SG-004": {
        "NIST CSF": ["PR.AC-3"],
        "SOC 2": ["CC6.6"],
        "CIS AWS": ["5.4"]
    },
    "SG-005": {"NIST CSF": ["PR.AC-3"], "SOC 2": ["CC6.1"], "CIS AWS": ["5.4"]},
    "SG-006": {"NIST CSF": ["DE.AE-3"], "SOC 2": ["CC7.2"], "CIS AWS": ["2.2.1"]},
    "SG-007": {"NIST CSF": ["PR.AC-3"], "SOC 2": ["CC6.6"], "CIS AWS": ["5.1"]},
}

def map_to_frameworks(findings, framework_selection="NIST CSF + SOC 2 + CIS"):
    for f in findings:
        fid = f.get("id", "")
        mapping = FRAMEWORK_MAPPING.get(fid, {})
        tags = []

        if "NIST" in framework_selection or "+" in framework_selection:
            for ctrl in mapping.get("NIST CSF", []):
                tags.append(f"NIST {ctrl}")
        if "SOC" in framework_selection or "+" in framework_selection:
            for ctrl in mapping.get("SOC 2", [])[:1]:  # limit tags
                tags.append(f"SOC2 {ctrl}")
        if "CIS" in framework_selection or "+" in framework_selection:
            for ctrl in mapping.get("CIS AWS", [])[:1]:
                tags.append(f"CIS {ctrl}")

        f["frameworks"] = tags

    return findings
