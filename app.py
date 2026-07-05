import streamlit as st
import json
import random
from datetime import datetime
from auditors.iam_auditor import audit_iam
from auditors.s3_auditor import audit_s3
from auditors.cloudtrail_auditor import audit_cloudtrail
from auditors.sg_auditor import audit_security_groups
from reports.pdf_generator import generate_pdf_report
from utils.framework_mapper import map_to_frameworks
from utils.scoring import compute_score

st.set_page_config(
    page_title="AWS Security Control Assurance Framework",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ── Custom CSS ────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');

:root {
    --aws-orange: #FF9900;
    --aws-dark: #0F1923;
    --aws-panel: #151E27;
    --aws-border: #1E2D3D;
    --aws-text: #C9D1D9;
    --aws-muted: #6E7A87;
    --critical: #FF4C4C;
    --high: #FF8C00;
    --medium: #FFD700;
    --low: #00C896;
    --pass: #00C896;
}

html, body, [class*="css"] {
    font-family: 'IBM Plex Sans', sans-serif;
    background-color: var(--aws-dark);
    color: var(--aws-text);
}

.stApp { background-color: var(--aws-dark); }

/* Sidebar */
section[data-testid="stSidebar"] {
    background-color: var(--aws-panel);
    border-right: 1px solid var(--aws-border);
}

/* Header */
.main-header {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 24px 0 8px 0;
    border-bottom: 2px solid var(--aws-orange);
    margin-bottom: 28px;
}
.main-header h1 {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 1.4rem;
    font-weight: 600;
    color: #fff;
    margin: 0;
    letter-spacing: -0.5px;
}
.main-header .badge {
    background: var(--aws-orange);
    color: #000;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.65rem;
    font-weight: 600;
    padding: 3px 10px;
    border-radius: 2px;
    letter-spacing: 1px;
}

/* Score card */
.score-card {
    background: var(--aws-panel);
    border: 1px solid var(--aws-border);
    border-top: 3px solid var(--aws-orange);
    border-radius: 4px;
    padding: 24px;
    text-align: center;
}
.score-grade {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 4rem;
    font-weight: 600;
    line-height: 1;
}
.score-label {
    font-size: 0.7rem;
    letter-spacing: 2px;
    color: var(--aws-muted);
    text-transform: uppercase;
    margin-top: 6px;
}
.score-pct {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 1.1rem;
    margin-top: 8px;
}

/* Metric cards */
.metric-row { display: flex; gap: 12px; margin-bottom: 16px; }
.metric-card {
    flex: 1;
    background: var(--aws-panel);
    border: 1px solid var(--aws-border);
    border-radius: 4px;
    padding: 18px 16px;
}
.metric-card .val {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 1.8rem;
    font-weight: 600;
    color: #fff;
}
.metric-card .lbl {
    font-size: 0.7rem;
    letter-spacing: 1.5px;
    color: var(--aws-muted);
    text-transform: uppercase;
    margin-top: 4px;
}

/* Finding cards */
.finding-card {
    background: var(--aws-panel);
    border: 1px solid var(--aws-border);
    border-left: 4px solid;
    border-radius: 4px;
    padding: 16px 18px;
    margin-bottom: 10px;
}
.finding-title {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.85rem;
    font-weight: 600;
    color: #fff;
    margin-bottom: 4px;
}
.finding-meta {
    font-size: 0.72rem;
    color: var(--aws-muted);
    margin-bottom: 8px;
    font-family: 'IBM Plex Mono', monospace;
}
.finding-desc { font-size: 0.82rem; color: var(--aws-text); margin-bottom: 8px; }
.finding-remed {
    font-size: 0.78rem;
    color: var(--aws-orange);
    font-style: italic;
}
.tag {
    display: inline-block;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.65rem;
    padding: 2px 8px;
    border-radius: 2px;
    margin-right: 6px;
    font-weight: 600;
    letter-spacing: 0.5px;
}
.tag-nist { background: #1a2a4a; color: #58a6ff; }
.tag-soc2 { background: #2a1a3a; color: #bc8cff; }
.tag-cis  { background: #1a3a2a; color: #3fb950; }

/* Section headers */
.section-header {
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.7rem;
    letter-spacing: 3px;
    color: var(--aws-orange);
    text-transform: uppercase;
    margin: 28px 0 14px 0;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--aws-border);
}

/* Service rows */
.service-bar-wrap { margin-bottom: 12px; }
.service-bar-label {
    display: flex;
    justify-content: space-between;
    font-size: 0.78rem;
    margin-bottom: 4px;
    font-family: 'IBM Plex Mono', monospace;
}
.service-bar-bg {
    background: var(--aws-border);
    border-radius: 2px;
    height: 6px;
    width: 100%;
}
.service-bar-fill {
    height: 6px;
    border-radius: 2px;
}

/* Buttons */
.stButton > button {
    background: var(--aws-orange) !important;
    color: #000 !important;
    font-family: 'IBM Plex Mono', monospace !important;
    font-weight: 600 !important;
    font-size: 0.78rem !important;
    letter-spacing: 1px !important;
    border: none !important;
    border-radius: 2px !important;
    padding: 10px 24px !important;
}
.stButton > button:hover { opacity: 0.85 !important; }

/* Selectbox, inputs */
.stSelectbox > div, .stTextInput > div > div {
    background: var(--aws-panel) !important;
    border-color: var(--aws-border) !important;
    color: var(--aws-text) !important;
    font-family: 'IBM Plex Mono', monospace !important;
}

/* Hide Streamlit branding */
#MainMenu, footer, header { visibility: hidden; }
</style>
""", unsafe_allow_html=True)

# ── Sidebar ───────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='padding:16px 0 24px 0; border-bottom:1px solid #1E2D3D; margin-bottom:20px;'>
        <div style='font-family:IBM Plex Mono,monospace; font-size:1rem; font-weight:600; color:#fff;'>🛡️ ASCAF</div>
        <div style='font-size:0.65rem; color:#6E7A87; letter-spacing:2px; margin-top:4px;'>AWS SECURITY CONTROL<br>ASSURANCE FRAMEWORK</div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("<div style='font-size:0.68rem;color:#6E7A87;letter-spacing:2px;margin-bottom:8px;'>CONNECTION MODE</div>", unsafe_allow_html=True)
    mode = st.selectbox("", ["🔬 Demo Mode (Simulated)", "☁️ Live AWS Account"], label_visibility="collapsed")

    if "Live" in mode:
        st.markdown("<div style='font-size:0.68rem;color:#6E7A87;letter-spacing:2px;margin:16px 0 8px 0;'>AWS CREDENTIALS</div>", unsafe_allow_html=True)
        aws_key = st.text_input("Access Key ID", type="password", placeholder="AKIA...")
        aws_secret = st.text_input("Secret Access Key", type="password", placeholder="••••••••")
        aws_region = st.text_input("Region", value="us-east-1")
        st.caption("Credentials used locally only. Never stored.")
    else:
        aws_key = aws_secret = aws_region = None
        st.markdown("""
        <div style='background:#1a2a1a;border:1px solid #2a4a2a;border-radius:4px;padding:12px;margin-top:12px;font-size:0.75rem;color:#3fb950;'>
        ✓ Demo uses realistic simulated findings across all 4 AWS services
        </div>
        """, unsafe_allow_html=True)

    st.markdown("<div style='font-size:0.68rem;color:#6E7A87;letter-spacing:2px;margin:20px 0 8px 0;'>AUDIT SCOPE</div>", unsafe_allow_html=True)
    audit_iam_cb = st.checkbox("IAM Policies & Users", value=True)
    audit_s3_cb = st.checkbox("S3 Buckets", value=True)
    audit_ct_cb = st.checkbox("CloudTrail Logging", value=True)
    audit_sg_cb = st.checkbox("Security Groups", value=True)

    st.markdown("<div style='font-size:0.68rem;color:#6E7A87;letter-spacing:2px;margin:20px 0 8px 0;'>COMPLIANCE MAPPING</div>", unsafe_allow_html=True)
    framework = st.selectbox("", ["NIST CSF + SOC 2 + CIS", "NIST CSF only", "SOC 2 TSC only", "CIS AWS Benchmark"], label_visibility="collapsed")

    st.markdown("<br>", unsafe_allow_html=True)
    run_audit = st.button("▶  RUN AUDIT", use_container_width=True)

# ── Header ────────────────────────────────────────────────────────────────────
st.markdown("""
<div class='main-header'>
    <div>
        <div style='font-family:IBM Plex Mono,monospace;font-size:0.6rem;letter-spacing:3px;color:#6E7A87;margin-bottom:4px;'>AMAZON WEB SERVICES</div>
        <h1>Security Control Assurance Framework</h1>
    </div>
    <span class='badge'>v1.0</span>
</div>
""", unsafe_allow_html=True)

# ── State ─────────────────────────────────────────────────────────────────────
if "results" not in st.session_state:
    st.session_state.results = None
if "run_time" not in st.session_state:
    st.session_state.run_time = None

# ── Run audit ─────────────────────────────────────────────────────────────────
if run_audit:
    with st.spinner("Running security control checks..."):
        import time
        findings = []
        services_checked = []

        if audit_iam_cb:
            findings += audit_iam(live="Live" in mode, key=aws_key, secret=aws_secret, region=aws_region)
            services_checked.append("IAM")
        if audit_s3_cb:
            findings += audit_s3(live="Live" in mode, key=aws_key, secret=aws_secret, region=aws_region)
            services_checked.append("S3")
        if audit_ct_cb:
            findings += audit_cloudtrail(live="Live" in mode, key=aws_key, secret=aws_secret, region=aws_region)
            services_checked.append("CloudTrail")
        if audit_sg_cb:
            findings += audit_security_groups(live="Live" in mode, key=aws_key, secret=aws_secret, region=aws_region)
            services_checked.append("Security Groups")

        findings = map_to_frameworks(findings, framework)
        score_data = compute_score(findings)

        st.session_state.results = {
            "findings": findings,
            "score": score_data,
            "services": services_checked,
            "framework": framework,
            "account": "123456789012" if "Demo" in mode else "Live Account",
            "region": aws_region or "us-east-1"
        }
        st.session_state.run_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
        time.sleep(0.5)
    st.rerun()

# ── Results ───────────────────────────────────────────────────────────────────
if st.session_state.results:
    r = st.session_state.results
    findings = r["findings"]
    score = r["score"]

    severity_color = {"CRITICAL": "#FF4C4C", "HIGH": "#FF8C00", "MEDIUM": "#FFD700", "LOW": "#00C896", "PASS": "#00C896"}

    # KPI row
    col_grade, col_m1, col_m2, col_m3, col_m4 = st.columns([1.2, 1, 1, 1, 1])

    grade_colors = {"A": "#00C896", "B": "#3fb950", "C": "#FFD700", "D": "#FF8C00", "F": "#FF4C4C"}
    gc = grade_colors.get(score["grade"], "#fff")

    with col_grade:
        st.markdown(f"""
        <div class='score-card'>
            <div class='score-grade' style='color:{gc};'>{score["grade"]}</div>
            <div class='score-pct' style='color:{gc};'>{score["pct"]}%</div>
            <div class='score-label'>Security Score</div>
        </div>
        """, unsafe_allow_html=True)

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PASS": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    for sev, col in zip(["CRITICAL","HIGH","MEDIUM","PASS"], [col_m1, col_m2, col_m3, col_m4]):
        with col:
            st.markdown(f"""
            <div class='metric-card'>
                <div class='val' style='color:{severity_color[sev]};'>{counts[sev]}</div>
                <div class='lbl'>{sev}</div>
            </div>
            """, unsafe_allow_html=True)

    # Meta info
    st.markdown(f"""
    <div style='display:flex;gap:24px;font-family:IBM Plex Mono,monospace;font-size:0.7rem;color:#6E7A87;margin-bottom:4px;'>
        <span>🕐 {st.session_state.run_time}</span>
        <span>📋 {len(findings)} findings</span>
        <span>☁️ Account: {r["account"]}</span>
        <span>🌎 {r["region"]}</span>
        <span>📐 {r["framework"]}</span>
    </div>
    """, unsafe_allow_html=True)

    # Service breakdown
    st.markdown("<div class='section-header'>Control Coverage by Service</div>", unsafe_allow_html=True)
    service_cols = st.columns(len(r["services"]) or 1)
    service_findings = {}
    for f in findings:
        svc = f.get("service", "Unknown")
        service_findings.setdefault(svc, {"total": 0, "pass": 0})
        service_findings[svc]["total"] += 1
        if f["severity"] == "PASS":
            service_findings[svc]["pass"] += 1

    for i, svc in enumerate(r["services"]):
        svc_map = {"IAM": "IAM", "S3": "S3", "CloudTrail": "CloudTrail", "Security Groups": "SecurityGroups"}
        key = svc_map.get(svc, svc)
        data = service_findings.get(key, {"total": 1, "pass": 0})
        pct = int((data["pass"] / max(data["total"], 1)) * 100)
        bar_color = "#00C896" if pct >= 70 else "#FF8C00" if pct >= 40 else "#FF4C4C"
        with service_cols[i]:
            st.markdown(f"""
            <div style='background:#151E27;border:1px solid #1E2D3D;border-radius:4px;padding:16px;'>
                <div style='font-family:IBM Plex Mono,monospace;font-size:0.75rem;color:#fff;margin-bottom:8px;font-weight:600;'>{svc}</div>
                <div style='font-family:IBM Plex Mono,monospace;font-size:1.4rem;color:{bar_color};font-weight:600;'>{pct}%</div>
                <div style='font-size:0.68rem;color:#6E7A87;margin:4px 0 10px;'>{data["pass"]}/{data["total"]} controls passing</div>
                <div style='background:#1E2D3D;border-radius:2px;height:5px;'>
                    <div style='background:{bar_color};width:{pct}%;height:5px;border-radius:2px;'></div>
                </div>
            </div>
            """, unsafe_allow_html=True)

    # Findings table
    st.markdown("<div class='section-header'>Audit Findings</div>", unsafe_allow_html=True)

    filter_col1, filter_col2, filter_col3 = st.columns(3)
    with filter_col1:
        sev_filter = st.selectbox("Severity", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS"], label_visibility="collapsed")
    with filter_col2:
        svc_filter = st.selectbox("Service", ["All"] + r["services"], label_visibility="collapsed")
    with filter_col3:
        search = st.text_input("Search findings...", placeholder="e.g. MFA, public, encryption", label_visibility="collapsed")

    filtered = findings
    if sev_filter != "All":
        filtered = [f for f in filtered if f["severity"] == sev_filter]
    if svc_filter != "All":
        svc_map2 = {"IAM": "IAM", "S3": "S3", "CloudTrail": "CloudTrail", "Security Groups": "SecurityGroups"}
        filtered = [f for f in filtered if f.get("service") == svc_map2.get(svc_filter, svc_filter)]
    if search:
        filtered = [f for f in filtered if search.lower() in f["title"].lower() or search.lower() in f["description"].lower()]

    # Sort: critical first
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "PASS": 4}
    filtered.sort(key=lambda x: sev_order.get(x["severity"], 5))

    for f in filtered:
        sc = severity_color.get(f["severity"], "#fff")
        tags_html = ""
        for tag in f.get("frameworks", []):
            cls = "tag-nist" if "NIST" in tag else "tag-soc2" if "SOC" in tag else "tag-cis"
            tags_html += f"<span class='tag {cls}'>{tag}</span>"

        st.markdown(f"""
        <div class='finding-card' style='border-left-color:{sc};'>
            <div class='finding-title'>{f["id"]} — {f["title"]}</div>
            <div class='finding-meta'>
                <span style='color:{sc};font-weight:600;'>{f["severity"]}</span>
                &nbsp;·&nbsp;{f.get("service","—")}&nbsp;·&nbsp;{f.get("resource","—")}
                &nbsp;&nbsp;{tags_html}
            </div>
            <div class='finding-desc'>{f["description"]}</div>
            <div class='finding-remed'>→ {f["remediation"]}</div>
        </div>
        """, unsafe_allow_html=True)

    if not filtered:
        st.markdown("<div style='text-align:center;color:#6E7A87;padding:40px;font-family:IBM Plex Mono,monospace;font-size:0.8rem;'>No findings match the current filters.</div>", unsafe_allow_html=True)

    # Export
    st.markdown("<div class='section-header'>Export</div>", unsafe_allow_html=True)
    exp_col1, exp_col2, _ = st.columns([1, 1, 2])
    with exp_col1:
        if st.button("📄  EXPORT PDF REPORT"):
            pdf_bytes = generate_pdf_report(r, st.session_state.run_time)
            st.download_button(
                "⬇ Download PDF",
                data=pdf_bytes,
                file_name=f"aws_assurance_report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf",
                mime="application/pdf"
            )
    with exp_col2:
        if st.button("📊  EXPORT JSON EVIDENCE"):
            evidence = json.dumps({"metadata": {"run_time": st.session_state.run_time, "account": r["account"], "framework": r["framework"]}, "score": r["score"], "findings": r["findings"]}, indent=2)
            st.download_button("⬇ Download JSON", data=evidence, file_name=f"aws_evidence_{datetime.now().strftime('%Y%m%d_%H%M')}.json", mime="application/json")

else:
    # Empty state
    st.markdown("""
    <div style='text-align:center;padding:80px 40px;'>
        <div style='font-size:3rem;margin-bottom:16px;'>🛡️</div>
        <div style='font-family:IBM Plex Mono,monospace;font-size:1rem;color:#fff;margin-bottom:8px;'>Ready to Audit</div>
        <div style='font-size:0.82rem;color:#6E7A87;max-width:400px;margin:0 auto 24px;line-height:1.6;'>
            Configure your audit scope in the sidebar and click <strong style='color:#FF9900;'>RUN AUDIT</strong> to begin 
            automated security control validation across your AWS environment.
        </div>
        <div style='display:flex;justify-content:center;gap:16px;flex-wrap:wrap;'>
            <div style='background:#151E27;border:1px solid #1E2D3D;border-radius:4px;padding:12px 20px;font-size:0.75rem;color:#6E7A87;font-family:IBM Plex Mono,monospace;'>
                IAM · S3 · CloudTrail · Security Groups
            </div>
            <div style='background:#151E27;border:1px solid #1E2D3D;border-radius:4px;padding:12px 20px;font-size:0.75rem;color:#6E7A87;font-family:IBM Plex Mono,monospace;'>
                NIST CSF · SOC 2 · CIS AWS
            </div>
        </div>
    </div>
    """, unsafe_allow_html=True)
