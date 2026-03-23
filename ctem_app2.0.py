"""
CTEM Vulnerability Prioritization Engine
=========================================
Single-file Streamlit application.
Scoring engine + Qualys CSV parser + UI.

Run:
    pip install streamlit pandas plotly openpyxl
    python -m streamlit run ctem_app.py
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
from dataclasses import dataclass, asdict
from datetime import date, timedelta

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ══════════════════════════════════════════════════════════════════════════════
#  SCORING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

KNOWN_EXPLOITED: set[str] = {
    "CVE-2021-44228", "CVE-2021-45046", "CVE-2021-45105", "CVE-2022-26134",
    "CVE-2023-34362", "CVE-2023-46604", "CVE-2022-22965", "CVE-2021-26084",
    "CVE-2023-4911",  "CVE-2023-44487", "CVE-2022-30190", "CVE-2021-34527",
    "CVE-2023-23397", "CVE-2022-1388",  "CVE-2022-41082", "CVE-2023-20198",
    "CVE-2020-1472",  "CVE-2019-0708",  "CVE-2017-0144",
}

EPSS_DB: dict[str, float] = {
    "CVE-2021-44228": 0.977, "CVE-2022-26134": 0.973, "CVE-2023-34362": 0.968,
    "CVE-2023-46604": 0.965, "CVE-2022-22965": 0.961, "CVE-2021-26084": 0.958,
    "CVE-2022-30190": 0.945, "CVE-2021-34527": 0.941, "CVE-2022-41082": 0.887,
    "CVE-2023-20198": 0.923, "CVE-2022-1388":  0.889, "CVE-2023-23397": 0.871,
    "CVE-2020-1472":  0.934, "CVE-2019-0708":  0.921, "CVE-2017-0144":  0.976,
    "CVE-2021-45046": 0.963, "CVE-2021-45105": 0.812, "CVE-2023-44487": 0.810,
    "CVE-2023-4911":  0.824, "CVE-2022-0185":  0.601,
}

WEIGHTS = {
    "exploitability":    0.30,
    "asset_criticality": 0.25,
    "exposure":          0.20,
    "impact":            0.15,
    "threat_intel":      0.10,
}

CRIT_MAP   = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}
EXPOSE_MAP = {"internet": 10.0, "dmz": 7.5, "internal": 5.0, "isolated": 2.0}
DEADLINE_DAYS = {"CRITICAL": 3, "HIGH": 14, "MEDIUM": 30, "LOW": 90}

CATEGORY_TEAM = {
    "web application": "Web / AppSec",
    "application":     "Platform Engineering",
    "os":              "Systems / SRE",
    "network":         "Network Engineering",
    "database":        "Database Team",
    "email":           "Exchange / Messaging",
    "email client":    "End-User Computing",
    "ad/directory":    "Identity & Access",
    "web server":      "Web / AppSec",
}

# Priority display labels used across the UI
PRIORITY_LABELS = {
    "CRITICAL": "Critical",
    "HIGH":     "High",
    "MEDIUM":   "Medium",
    "LOW":      "Low",
}

# Blue-anchored colour palette — severity indicated by shade/accent, not hue
PRIORITY_COLORS = {
    "CRITICAL": "#b91c1c",   # deep red — retained for unambiguous risk signal
    "HIGH":     "#c2410c",   # dark orange-red
    "MEDIUM":   "#1d4ed8",   # primary blue
    "LOW":      "#1e40af",   # deeper blue
}

# Accent blues used in charts and UI chrome
BLUE_DARK   = "#1e3a5f"
BLUE_MID    = "#1d4ed8"
BLUE_LIGHT  = "#3b82f6"
BLUE_PALE   = "#dbeafe"


@dataclass
class Vuln:
    id:                int
    ip:                str
    dns:               str
    qid:               str
    cve_id:            str
    all_cves:          list
    cvss:              float
    severity:          int
    title:             str
    os:                str
    port:              str
    solution:          str
    category:          str
    asset_criticality: str
    exposure:          str
    epss:              float
    in_kev:            bool
    final_score:       int
    priority:          str
    score_exploit:     float
    score_asset:       float
    score_exposure:    float
    score_impact:      float
    score_ti:          float
    owner_team:        str
    deadline:          str


def _get_epss(cve_id: str) -> float:
    if cve_id in EPSS_DB:
        return EPSS_DB[cve_id]
    digest = int(hashlib.sha256(cve_id.encode()).hexdigest(), 16)
    return round(min(0.85, max(0.001, (digest % 1000) / 2000)), 4)


def _infer_exposure(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        return "internal" if (addr.is_private or addr.is_loopback or addr.is_link_local) else "internet"
    except ValueError:
        return "internal"


def _infer_criticality(os_str: str, port: str) -> str:
    if port in ("80", "443", "8080", "8443"):
        return "critical"
    ol = os_str.lower()
    if any(k in ol for k in ("server", "rhel", "centos")):
        return "high"
    if any(k in ol for k in ("linux", "ubuntu", "debian")):
        return "high"
    return "medium"


def _owner_team(category: str) -> str:
    return CATEGORY_TEAM.get(category.lower().strip(), "IT Security")


def _deadline(priority: str) -> str:
    days = DEADLINE_DAYS.get(priority, 90)
    return (date.today() + timedelta(days=days)).strftime("%Y-%m-%d")


def score_vuln(cve_id: str, cvss: float, asset_criticality: str, exposure: str) -> tuple:
    epss   = _get_epss(cve_id)
    in_kev = cve_id in KNOWN_EXPLOITED

    s_exp  = min(10.0, epss * 10 * (1.2 if in_kev else 1.0))
    s_ast  = CRIT_MAP.get(asset_criticality, 5.0)
    s_exp2 = EXPOSE_MAP.get(exposure, 5.0)
    s_imp  = min(10.0, cvss * 1.4)
    s_ti   = 10.0 if in_kev else (7.0 if epss > 0.5 else (4.0 if epss > 0.1 else 1.0))

    raw = (s_exp  * WEIGHTS["exploitability"] +
           s_ast  * WEIGHTS["asset_criticality"] +
           s_exp2 * WEIGHTS["exposure"] +
           s_imp  * WEIGHTS["impact"] +
           s_ti   * WEIGHTS["threat_intel"])

    score    = round(raw * 10)
    priority = ("CRITICAL" if score >= 75 else
                "HIGH"     if score >= 55 else
                "MEDIUM"   if score >= 35 else "LOW")
    return score, priority, epss, in_kev, s_exp, s_ast, s_exp2, s_imp, s_ti


# ══════════════════════════════════════════════════════════════════════════════
#  QUALYS CSV PARSER
# ══════════════════════════════════════════════════════════════════════════════

ALIASES = {
    "ip":       ["ip", "host ip", "host"],
    "dns":      ["dns", "hostname", "fqdn", "asset name"],
    "qid":      ["qid", "vuln id", "vulnerability id"],
    "cve":      ["cve id", "cve", "cves"],
    "severity": ["severity"],
    "cvss":     ["cvss3 base", "cvss base", "cvss score", "cvss"],
    "title":    ["title", "vulnerability", "vuln title", "name"],
    "os":       ["operating system", "os"],
    "port":     ["port", "protocol"],
    "solution": ["solution", "remediation"],
    "category": ["category", "vuln type", "type"],
}


def _col(header: list[str], names: list[str]) -> int:
    for n in names:
        for i, h in enumerate(header):
            if n in h:
                return i
    return -1


def parse_csv(text: str) -> list[Vuln]:
    reader = csv.reader(io.StringIO(text.strip()))
    rows   = [r for r in reader if any(r)]
    if len(rows) < 2:
        raise ValueError("Need a header row and at least one data row.")

    header = [h.strip().lower() for h in rows[0]]
    cols   = {f: _col(header, a) for f, a in ALIASES.items()}

    def cell(row, f):
        i = cols[f]
        return row[i].strip() if i != -1 and i < len(row) else ""

    out = []
    for n, row in enumerate(rows[1:], 1):
        ip_s  = cell(row, "ip")
        cve_r = cell(row, "cve")
        cves  = [c.upper() for c in re.findall(r"CVE-\d{4}-\d+", cve_r, re.I)]
        cve   = cves[0] if cves else f"QID-{cell(row, 'qid') or n}"

        sev_r = cell(row, "severity")
        sev   = int(sev_r) if sev_r.isdigit() else 0
        try:    cvss = float(cell(row, "cvss")) or sev * 1.9
        except: cvss = sev * 1.9
        cvss  = round(min(10.0, max(0.0, cvss)), 1)

        os_s  = cell(row, "os")
        port  = cell(row, "port")
        cat   = cell(row, "category")
        ac    = _infer_criticality(os_s, port)
        exp   = _infer_exposure(ip_s)

        sc, pr, epss, kev, se, sa, sx, si, st_ = score_vuln(cve, cvss, ac, exp)

        out.append(Vuln(
            id=n, ip=ip_s, dns=cell(row, "dns"), qid=cell(row, "qid"),
            cve_id=cve, all_cves=cves, cvss=cvss, severity=sev,
            title=cell(row, "title") or f"Vulnerability {cve}",
            os=os_s, port=port, solution=cell(row, "solution"),
            category=cat, asset_criticality=ac, exposure=exp,
            epss=epss, in_kev=kev, final_score=sc, priority=pr,
            score_exploit=se, score_asset=sa, score_exposure=sx,
            score_impact=si, score_ti=st_,
            owner_team=_owner_team(cat),
            deadline=_deadline(pr),
        ))
    return out


def vulns_to_df(vulns: list[Vuln]) -> pd.DataFrame:
    df = pd.DataFrame([asdict(v) for v in vulns])
    df["epss_pct"]       = (df["epss"] * 100).round(1)
    df["kev_label"]      = df["in_kev"].map({True: "KEV", False: ""})
    df["priority_order"] = df["priority"].map({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3})
    return df.sort_values("priority_order").reset_index(drop=True)


# ══════════════════════════════════════════════════════════════════════════════
#  DEMO DATA
# ══════════════════════════════════════════════════════════════════════════════

DEMO_CSV = """IP,DNS,QID,CVE ID,Severity,CVSS Base,Title,OS,Port,Category,Solution
203.0.113.45,webserver01.corp.com,150081,CVE-2021-44228,5,10.0,Apache Log4Shell RCE,Windows Server 2019,443,Web Application,Update Log4j to 2.17.0+
10.0.1.22,dbserver02.corp.com,150082,CVE-2023-34362,5,9.8,MOVEit Transfer SQL Injection,Windows Server 2016,443,Database,Apply vendor patch immediately
192.168.1.100,workstation03.corp.com,150083,CVE-2022-30190,5,7.8,Microsoft Follina MSDT RCE,Windows 10,0,OS,Apply KB5014699
10.0.2.50,appserver04.corp.com,150084,CVE-2023-46604,5,9.8,Apache ActiveMQ RCE,Linux RHEL 8,61616,Application,Upgrade to ActiveMQ 5.15.16
203.0.113.12,vpn01.corp.com,150085,CVE-2022-1388,5,9.8,F5 BIG-IP iControl REST Auth Bypass,BIG-IP,443,Network,Install patch F5-K23605346
10.0.3.15,fileserver05.corp.com,150086,CVE-2021-34527,5,8.8,Windows PrintNightmare RCE,Windows Server 2019,445,OS,Apply KB5004945
10.0.1.33,appserver06.corp.com,150087,CVE-2022-26134,5,9.8,Confluence OGNL Injection RCE,Linux Ubuntu 20.04,8090,Application,Upgrade Confluence to 7.18.1
203.0.113.78,mail01.corp.com,150088,CVE-2022-41082,4,8.8,Microsoft Exchange ProxyNotShell RCE,Windows Server 2019,443,Email,Apply November 2022 Exchange CU
10.0.2.88,intranet01.corp.com,150089,CVE-2023-20198,5,10.0,Cisco IOS XE Web UI Privilege Escalation,Cisco IOS XE,443,Network,Disable HTTP/HTTPS server or apply patch
10.0.4.20,devserver07.corp.com,150090,CVE-2023-23397,4,9.8,Microsoft Outlook NTLM Hash Leak,Windows Server 2022,0,Email Client,Apply March 2023 Patch Tuesday
10.0.1.55,workstation08.corp.com,150091,CVE-2021-26084,4,9.8,Atlassian Confluence Server OGNL Injection,Windows 10,8090,Application,Upgrade Confluence
203.0.113.33,api01.corp.com,150092,CVE-2023-44487,4,7.5,HTTP/2 Rapid Reset DoS,Linux Ubuntu 22.04,443,Web Server,Update web server or apply mitigations
10.0.2.11,workstation09.corp.com,150093,CVE-2022-22965,4,9.8,Spring4Shell Spring Framework RCE,Windows 10,8080,Application,Upgrade Spring Framework to 5.3.18+
10.0.3.44,server10.corp.com,150094,CVE-2023-4911,3,7.8,glibc Buffer Overflow (Looney Tunables),Linux Ubuntu 22.04,0,OS,Update glibc package
10.0.5.22,workstation11.corp.com,150095,CVE-2022-0185,3,8.8,Linux Kernel Heap Buffer Overflow,Linux Debian 11,0,OS,Upgrade kernel to 5.16.2+
10.0.1.88,server12.corp.com,150096,CVE-2021-45046,3,9.0,Apache Log4j2 Context Lookup RCE,Linux RHEL 7,8080,Application,Update Log4j to 2.17.0+
10.0.2.60,workstation13.corp.com,150097,CVE-2020-1472,4,10.0,ZeroLogon Netlogon EoP,Windows Server 2016,445,AD/Directory,Apply August 2020 Patch Tuesday
10.0.3.77,server14.corp.com,150098,CVE-2019-0708,4,9.8,BlueKeep RDP RCE,Windows Server 2008 R2,3389,OS,Apply KB4499175 and disable RDP if unused
10.0.4.55,workstation15.corp.com,150099,CVE-2017-0144,3,9.8,EternalBlue SMB RCE,Windows 7,445,OS,Apply MS17-010 or disable SMBv1
10.0.5.10,server16.corp.com,150100,CVE-2021-45105,2,7.5,Apache Log4j2 DoS,Linux CentOS 7,8443,Application,Update Log4j to 2.17.0+"""


# ══════════════════════════════════════════════════════════════════════════════
#  EXPORT HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def df_to_excel(df: pd.DataFrame) -> bytes:
    buf = io.BytesIO()
    display_cols = [
        "priority", "final_score", "title", "cve_id", "ip", "dns",
        "cvss", "epss_pct", "kev_label", "owner_team", "deadline",
        "asset_criticality", "exposure", "os", "port", "category", "solution",
    ]
    rename = {
        "priority": "Priority", "final_score": "CTEM Score", "title": "Vulnerability",
        "cve_id": "CVE", "ip": "Host IP", "dns": "Hostname", "cvss": "CVSS",
        "epss_pct": "EPSS %", "kev_label": "KEV", "owner_team": "Owner Team",
        "deadline": "Remediation Deadline", "asset_criticality": "Asset Criticality",
        "exposure": "Exposure", "os": "OS", "port": "Port",
        "category": "Category", "solution": "Remediation Steps",
    }
    cols = [c for c in display_cols if c in df.columns]
    out  = df[cols].rename(columns=rename)
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        out.to_excel(writer, sheet_name="Findings", index=False)
        ws = writer.sheets["Findings"]
        for col_cells in ws.columns:
            length = max(len(str(c.value or "")) for c in col_cells) + 4
            ws.column_dimensions[col_cells[0].column_letter].width = min(length, 60)
    return buf.getvalue()


def team_brief_excel(df: pd.DataFrame, team: str) -> bytes:
    """Export vulnerability + asset inventory for the selected team as Excel."""
    buf = io.BytesIO()
    tdf = df[df["owner_team"] == team].sort_values(["priority_order", "final_score"],
                                                     ascending=[True, False])

    # Sheet 1 — Vulnerability inventory
    vuln_cols = ["priority", "final_score", "title", "cve_id", "cvss",
                 "epss_pct", "kev_label", "deadline", "solution"]
    vuln_rename = {
        "priority": "Priority", "final_score": "CTEM Score", "title": "Vulnerability",
        "cve_id": "CVE", "cvss": "CVSS", "epss_pct": "EPSS %",
        "kev_label": "KEV", "deadline": "Deadline", "solution": "Remediation Steps",
    }

    # Sheet 2 — Asset inventory
    asset_grp = (
        tdf.groupby(["ip", "dns", "os", "exposure", "asset_criticality"])
           .agg(
               total=("final_score", "count"),
               max_score=("final_score", "max"),
               critical=("priority", lambda x: (x == "CRITICAL").sum()),
               high=("priority",     lambda x: (x == "HIGH").sum()),
               kev=("in_kev",        "sum"),
           )
           .reset_index()
           .sort_values("max_score", ascending=False)
    )
    asset_rename = {
        "ip": "Host IP", "dns": "Hostname", "os": "OS",
        "exposure": "Exposure", "asset_criticality": "Criticality",
        "total": "Total Vulns", "max_score": "Max CTEM Score",
        "critical": "Critical", "high": "High", "kev": "KEV",
    }

    vcols = [c for c in vuln_cols if c in tdf.columns]
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        tdf[vcols].rename(columns=vuln_rename).to_excel(
            writer, sheet_name="Vulnerability Inventory", index=False)
        asset_grp.rename(columns=asset_rename).to_excel(
            writer, sheet_name="Asset Inventory", index=False)
        for sheet in writer.sheets.values():
            for col_cells in sheet.columns:
                length = max(len(str(c.value or "")) for c in col_cells) + 4
                sheet.column_dimensions[col_cells[0].column_letter].width = min(length, 55)
    return buf.getvalue()


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE CONFIG & GLOBAL STYLES
# ══════════════════════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="CTEM Priority Engine",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(f"""
<style>
/* ── Fonts & base ── */
html, body, [class*="css"] {{
    font-family: 'Inter', 'Segoe UI', sans-serif;
}}

/* ── Sidebar ── */
section[data-testid="stSidebar"] {{
    background: {BLUE_DARK};
}}
section[data-testid="stSidebar"] * {{
    color: #e2e8f0 !important;
}}
section[data-testid="stSidebar"] h2,
section[data-testid="stSidebar"] h3 {{
    color: #ffffff !important;
    font-size: 13px;
    letter-spacing: .07em;
    text-transform: uppercase;
}}
section[data-testid="stSidebar"] hr {{
    border-color: rgba(255,255,255,.15);
}}

/* ── Top header bar ── */
.app-header {{
    background: {BLUE_DARK};
    color: #ffffff;
    padding: 18px 24px 14px;
    border-radius: 8px;
    margin-bottom: 20px;
}}
.app-header h1 {{
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    color: #ffffff;
    letter-spacing: -.01em;
}}
.app-header p {{
    margin: 4px 0 0;
    font-size: 13px;
    color: {BLUE_PALE};
    opacity: .9;
}}

/* ── KPI metric cards ── */
[data-testid="metric-container"] {{
    background: #f0f6ff;
    border: 1px solid #bfdbfe;
    border-radius: 8px;
    padding: 14px 18px;
}}
[data-testid="metric-container"] [data-testid="stMetricLabel"] {{
    font-size: 11px !important;
    font-weight: 600 !important;
    text-transform: uppercase;
    letter-spacing: .06em;
    color: {BLUE_DARK} !important;
}}
[data-testid="metric-container"] [data-testid="stMetricValue"] {{
    font-size: 26px !important;
    font-weight: 700 !important;
    color: {BLUE_MID} !important;
}}

/* ── Section labels ── */
.section-label {{
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .09em;
    text-transform: uppercase;
    color: {BLUE_DARK};
    border-bottom: 2px solid {BLUE_PALE};
    padding-bottom: 5px;
    margin-bottom: 12px;
}}

/* ── Priority badges ── */
.badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: .06em;
    text-transform: uppercase;
}}
.badge-CRITICAL {{ background: #fef2f2; color: #991b1b; border: 1px solid #fca5a5; }}
.badge-HIGH     {{ background: #fff7ed; color: #9a3412; border: 1px solid #fdba74; }}
.badge-MEDIUM   {{ background: {BLUE_PALE}; color: {BLUE_DARK}; border: 1px solid #93c5fd; }}
.badge-LOW      {{ background: #f0fdf4; color: #166534; border: 1px solid #86efac; }}

/* ── Vulnerability card (teams tab) ── */
.vuln-card {{
    border-left: 3px solid {BLUE_LIGHT};
    background: #f8faff;
    border-radius: 0 6px 6px 0;
    padding: 12px 16px;
    margin-bottom: 8px;
    font-size: 13px;
    line-height: 1.6;
}}
.vuln-card.CRITICAL {{ border-color: #dc2626; background: #fef9f9; }}
.vuln-card.HIGH     {{ border-color: #ea580c; background: #fff9f6; }}
.vuln-card.MEDIUM   {{ border-color: {BLUE_LIGHT}; background: #f8faff; }}
.vuln-card.LOW      {{ border-color: #16a34a; background: #f7fdf8; }}

/* ── Tabs ── */
.stTabs [data-baseweb="tab-list"] {{
    gap: 2px;
    border-bottom: 2px solid {BLUE_PALE};
}}
.stTabs [data-baseweb="tab"] {{
    padding: 8px 22px;
    font-size: 13px;
    font-weight: 600;
    color: #64748b;
    border-radius: 4px 4px 0 0;
}}
.stTabs [aria-selected="true"] {{
    color: {BLUE_MID} !important;
    border-bottom: 2px solid {BLUE_MID} !important;
}}

/* ── Dataframe ── */
[data-testid="stDataFrame"] {{
    border: 1px solid #bfdbfe;
    border-radius: 6px;
    overflow: hidden;
}}

/* ── Download buttons ── */
.stDownloadButton > button {{
    background: {BLUE_MID} !important;
    color: #ffffff !important;
    border: none !important;
    font-weight: 600 !important;
    border-radius: 5px !important;
    padding: 8px 18px !important;
}}
.stDownloadButton > button:hover {{
    background: {BLUE_DARK} !important;
}}

/* ── Primary buttons ── */
.stButton > button {{
    background: {BLUE_MID} !important;
    color: #ffffff !important;
    border: none !important;
    font-weight: 600 !important;
    border-radius: 5px !important;
}}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  CHART BUILDERS
# ══════════════════════════════════════════════════════════════════════════════

def chart_risk_donut(df: pd.DataFrame) -> go.Figure:
    counts = df["priority"].value_counts().reindex(
        ["CRITICAL", "HIGH", "MEDIUM", "LOW"], fill_value=0)
    colors = [PRIORITY_COLORS[p] for p in counts.index]
    fig = go.Figure(go.Pie(
        labels=counts.index, values=counts.values,
        hole=0.60, marker_colors=colors,
        textinfo="label+value", textfont_size=12,
        hovertemplate="<b>%{label}</b><br>%{value} findings (%{percent})<extra></extra>",
    ))
    fig.update_layout(
        showlegend=False, height=220,
        margin=dict(t=8, b=8, l=8, r=8),
        paper_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def chart_score_histogram(df: pd.DataFrame) -> go.Figure:
    fig = px.histogram(
        df, x="final_score", nbins=20,
        color="priority",
        color_discrete_map=PRIORITY_COLORS,
        category_orders={"priority": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
        template="simple_white",
    )
    fig.update_layout(
        height=230, bargap=0.06, showlegend=False,
        margin=dict(t=8, b=30, l=30, r=8),
        paper_bgcolor="rgba(0,0,0,0)",
        xaxis_title="CTEM Score (0-100)", yaxis_title="Count",
        xaxis=dict(color=BLUE_DARK), yaxis=dict(color=BLUE_DARK),
    )
    return fig


def chart_team_burden(df: pd.DataFrame) -> go.Figure:
    grp = (df.groupby(["owner_team", "priority"])
             .size().reset_index(name="count"))
    fig = px.bar(
        grp, x="owner_team", y="count", color="priority",
        color_discrete_map=PRIORITY_COLORS,
        category_orders={"priority": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
        labels={"owner_team": "Team", "count": "Findings", "priority": "Priority"},
        template="simple_white",
    )
    fig.update_layout(
        height=290, xaxis_tickangle=-30, bargap=0.25,
        margin=dict(t=8, b=80, l=30, r=8),
        paper_bgcolor="rgba(0,0,0,0)",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0,
                    font=dict(size=11)),
        xaxis=dict(color=BLUE_DARK), yaxis=dict(color=BLUE_DARK),
    )
    return fig


def chart_epss_cvss_scatter(df: pd.DataFrame) -> go.Figure:
    fig = px.scatter(
        df, x="cvss", y="epss_pct",
        size="final_score", color="priority",
        color_discrete_map=PRIORITY_COLORS,
        hover_name="title",
        hover_data={"cve_id": True, "ip": True, "final_score": True,
                    "epss_pct": ":.1f", "cvss": True, "owner_team": True},
        labels={"cvss": "CVSS Score", "epss_pct": "EPSS %", "final_score": "CTEM Score"},
        template="simple_white",
        size_max=26,
    )
    fig.add_hline(y=50, line_dash="dot", line_color="#94a3b8",
                  annotation_text="EPSS 50%", annotation_position="right",
                  annotation_font_size=10)
    fig.add_vline(x=7.0, line_dash="dot", line_color="#94a3b8",
                  annotation_text="CVSS 7.0", annotation_position="top",
                  annotation_font_size=10)
    fig.update_layout(
        height=340, margin=dict(t=20, b=40, l=40, r=20),
        paper_bgcolor="rgba(0,0,0,0)",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0,
                    font=dict(size=11)),
        xaxis=dict(color=BLUE_DARK), yaxis=dict(color=BLUE_DARK),
    )
    return fig


def chart_exposure_heatmap(df: pd.DataFrame) -> go.Figure:
    grp   = df.groupby(["exposure", "priority"]).size().reset_index(name="count")
    pivot = grp.pivot(index="exposure", columns="priority", values="count").fillna(0)
    for col in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if col not in pivot.columns:
            pivot[col] = 0
    pivot = pivot[["CRITICAL", "HIGH", "MEDIUM", "LOW"]]
    pivot = pivot.reindex(["internet", "dmz", "internal", "isolated"], fill_value=0)
    fig = go.Figure(go.Heatmap(
        z=pivot.values, x=pivot.columns.tolist(), y=pivot.index.tolist(),
        colorscale=[[0, BLUE_PALE], [0.5, BLUE_LIGHT], [1, BLUE_DARK]],
        text=pivot.values.astype(int), texttemplate="%{text}",
        showscale=False,
    ))
    fig.update_layout(
        height=195, margin=dict(t=8, b=30, l=75, r=8),
        xaxis_title="Priority", yaxis_title="Exposure Zone",
        paper_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(color=BLUE_DARK), yaxis=dict(color=BLUE_DARK),
    )
    return fig


def chart_score_radar(row: pd.Series) -> go.Figure:
    cats = ["Exploitability", "Asset Criticality", "Exposure", "Impact", "Threat Intel"]
    vals = [row["score_exploit"], row["score_asset"], row["score_exposure"],
            row["score_impact"],  row["score_ti"]]
    vals += [vals[0]]
    cats += [cats[0]]
    fig = go.Figure(go.Scatterpolar(
        r=vals, theta=cats, fill="toself",
        fillcolor=BLUE_PALE,
        line=dict(color=BLUE_MID, width=2),
    ))
    fig.update_layout(
        polar=dict(radialaxis=dict(visible=True, range=[0, 10], tickfont_size=9,
                                   gridcolor="#bfdbfe"),
                   angularaxis=dict(gridcolor="#bfdbfe")),
        showlegend=False, height=250,
        margin=dict(t=20, b=20, l=30, r=30),
        paper_bgcolor="rgba(0,0,0,0)",
    )
    return fig


# ══════════════════════════════════════════════════════════════════════════════
#  SIDEBAR — DATA LOAD + FILTERS + EXPORT
# ══════════════════════════════════════════════════════════════════════════════

with st.sidebar:
    st.markdown("## CTEM Engine")
    st.markdown("---")
    st.markdown("### Load Report")

    uploaded = st.file_uploader(
        "Upload Qualys CSV", type=["csv"], label_visibility="collapsed")

    if st.button("Load Demo Dataset", use_container_width=True):
        st.session_state["demo_loaded"] = True
        uploaded = None

    if "df" in st.session_state:
        df_all = st.session_state["df"]

        st.markdown("---")
        st.markdown("### Filters")

        priority_filter = st.multiselect(
            "Priority",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
        team_filter = st.multiselect(
            "Owner Team",
            sorted(df_all["owner_team"].unique()),
            default=list(df_all["owner_team"].unique()),
        )
        exposure_filter = st.multiselect(
            "Exposure Zone",
            sorted(df_all["exposure"].unique()),
            default=list(df_all["exposure"].unique()),
        )
        kev_only = st.checkbox("CISA KEV findings only", value=False)

        st.markdown("---")
        st.markdown("### Export")
        st.download_button(
            "Download Full Report (Excel)",
            data=df_to_excel(df_all),
            file_name=f"ctem_report_{date.today().isoformat()}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True,
        )

        st.markdown("---")
        st.caption(f"Report date: {date.today().isoformat()}")
        st.caption(f"Total findings loaded: {len(df_all)}")


# ══════════════════════════════════════════════════════════════════════════════
#  DATA LOAD / PARSE
# ══════════════════════════════════════════════════════════════════════════════

if uploaded is not None:
    try:
        text  = uploaded.read().decode("utf-8", errors="replace")
        vulns = parse_csv(text)
        st.session_state["df"] = vulns_to_df(vulns)
        st.session_state["demo_loaded"] = False
    except Exception as e:
        st.error(f"Parse error: {e}")
        st.stop()
elif st.session_state.get("demo_loaded"):
    vulns = parse_csv(DEMO_CSV)
    st.session_state["df"] = vulns_to_df(vulns)

# ── Landing page (no data loaded) ──
if "df" not in st.session_state:
    st.markdown(
        f"<div class='app-header'>"
        f"<h1>CTEM Vulnerability Prioritization Engine</h1>"
        f"<p>Upload a Qualys CSV report or load the demo dataset using the sidebar.</p>"
        f"</div>",
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    c1.info("**Dashboard**\n\nRisk overview, score distribution and exposure analysis.")
    c2.info("**By Team**\n\nVulnerability and asset inventory per owner team, with export.")
    c3.info("**By Asset**\n\nRisk concentration per host with full vulnerability detail.")
    st.markdown("---")
    st.markdown("**Scoring methodology**")
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Exploitability",   "30%", "EPSS x KEV")
    m2.metric("Asset Criticality","25%", "Business impact")
    m3.metric("Network Exposure", "20%", "Internet vs isolated")
    m4.metric("CVSS Impact",      "15%", "CIA triad")
    m5.metric("Threat Intel",     "10%", "Active exploitation")
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
#  APPLY FILTERS
# ══════════════════════════════════════════════════════════════════════════════

df_all = st.session_state["df"]

try:
    mask = (
        df_all["priority"].isin(priority_filter) &
        df_all["owner_team"].isin(team_filter) &
        df_all["exposure"].isin(exposure_filter)
    )
    if kev_only:
        mask &= df_all["in_kev"]
    df = df_all[mask].copy()
except NameError:
    df = df_all.copy()


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE HEADER
# ══════════════════════════════════════════════════════════════════════════════

st.markdown(
    f"<div class='app-header'>"
    f"<h1>CTEM Vulnerability Prioritization Engine</h1>"
    f"<p>Qualys report &nbsp;|&nbsp; CTEM scoring &nbsp;|&nbsp; Team remediation routing"
    f"&nbsp;&nbsp;&nbsp;Report date: {date.today().isoformat()}</p>"
    f"</div>",
    unsafe_allow_html=True,
)

# KPI strip
k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("Total Findings",    len(df))
k2.metric("Critical",          int((df["priority"] == "CRITICAL").sum()))
k3.metric("High",              int((df["priority"] == "HIGH").sum()))
k4.metric("Medium",            int((df["priority"] == "MEDIUM").sum()))
k5.metric("Low",               int((df["priority"] == "LOW").sum()))
k6.metric("CISA KEV",          int(df["in_kev"].sum()))

st.markdown("<div style='margin-top:4px'></div>", unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
#  TABS  —  Dashboard  |  By Team  |  By Asset
# ══════════════════════════════════════════════════════════════════════════════

tab_dash, tab_teams, tab_assets = st.tabs([
    "Dashboard",
    "By Team",
    "By Asset",
])


# ── TAB 1: DASHBOARD ──────────────────────────────────────────────────────────

with tab_dash:

    # Row 1 — three charts
    rc1, rc2, rc3 = st.columns([1, 1.6, 1.6])

    with rc1:
        st.markdown('<div class="section-label">Risk Distribution</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(chart_risk_donut(df), use_container_width=True,
                        config={"displayModeBar": False})

    with rc2:
        st.markdown('<div class="section-label">CTEM Score Distribution</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(chart_score_histogram(df), use_container_width=True,
                        config={"displayModeBar": False})

    with rc3:
        st.markdown('<div class="section-label">Exposure Zone by Priority</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(chart_exposure_heatmap(df), use_container_width=True,
                        config={"displayModeBar": False})

    st.markdown("<hr style='border-color:#dbeafe;margin:12px 0'>",
                unsafe_allow_html=True)

    # Row 2 — scatter + team burden
    rc4, rc5 = st.columns([1.5, 1])

    with rc4:
        st.markdown('<div class="section-label">Exploitability vs Impact (bubble = CTEM Score)</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(chart_epss_cvss_scatter(df), use_container_width=True,
                        config={"displayModeBar": False})

    with rc5:
        st.markdown('<div class="section-label">Remediation Burden by Team</div>',
                    unsafe_allow_html=True)
        st.plotly_chart(chart_team_burden(df), use_container_width=True,
                        config={"displayModeBar": False})

    st.markdown("<hr style='border-color:#dbeafe;margin:12px 0'>",
                unsafe_allow_html=True)

    # Top 10 priority findings
    st.markdown('<div class="section-label">Top 10 Priority Findings</div>',
                unsafe_allow_html=True)

    top10 = (df.sort_values(["priority_order", "final_score"], ascending=[True, False])
               .head(10))

    hdr = st.columns([0.55, 2.8, 0.55, 0.55, 0.55, 1.2, 1.5])
    for col, label in zip(hdr, ["Priority", "Vulnerability", "Score", "CVSS",
                                  "EPSS %", "Owner Team", "Deadline"]):
        col.markdown(
            f"<span style='font-size:11px;font-weight:700;color:{BLUE_DARK};"
            f"text-transform:uppercase;letter-spacing:.06em'>{label}</span>",
            unsafe_allow_html=True)

    st.markdown("<hr style='border-color:#dbeafe;margin:4px 0 8px'>",
                unsafe_allow_html=True)

    for _, row in top10.iterrows():
        c1, c2, c3, c4, c5, c6, c7 = st.columns([0.55, 2.8, 0.55, 0.55, 0.55, 1.2, 1.5])
        c1.markdown(
            f"<span class='badge badge-{row['priority']}'>"
            f"{PRIORITY_LABELS[row['priority']]}</span>",
            unsafe_allow_html=True)
        kev_tag = " &nbsp;<span style='font-size:10px;font-weight:700;" \
                  "color:#991b1b;background:#fef2f2;padding:1px 6px;" \
                  "border-radius:3px;border:1px solid #fca5a5'>KEV</span>" \
                  if row["in_kev"] else ""
        c2.markdown(
            f"<span style='font-size:13px;font-weight:600'>{row['title']}</span>"
            f"{kev_tag}<br>"
            f"<span style='font-size:11px;color:#64748b'>"
            f"{row['cve_id']} &nbsp;·&nbsp; {row['ip']}</span>",
            unsafe_allow_html=True)
        c3.markdown(f"<b style='color:{BLUE_MID}'>{row['final_score']}</b>",
                    unsafe_allow_html=True)
        c4.markdown(str(row["cvss"]))
        c5.markdown(f"{row['epss_pct']}%")
        c6.markdown(f"<span style='font-size:12px'>{row['owner_team']}</span>",
                    unsafe_allow_html=True)
        c7.markdown(
            f"<span style='font-size:12px;color:#64748b'>{row['deadline']}</span>",
            unsafe_allow_html=True)
        st.markdown("<hr style='border-color:#f0f6ff;margin:4px 0'>",
                    unsafe_allow_html=True)


# ── TAB 2: BY TEAM ────────────────────────────────────────────────────────────

with tab_teams:
    teams = sorted(df["owner_team"].unique())
    if not teams:
        st.info("No findings match the current filters.")
        st.stop()

    for team in teams:
        tdf = (df[df["owner_team"] == team]
               .sort_values(["priority_order", "final_score"],
                            ascending=[True, False]))
        if tdf.empty:
            continue

        total   = len(tdf)
        crit    = int((tdf["priority"] == "CRITICAL").sum())
        high    = int((tdf["priority"] == "HIGH").sum())
        kev_cnt = int(tdf["in_kev"].sum())

        # Team header block
        st.markdown(
            f"<div style='background:{BLUE_PALE};border-left:4px solid {BLUE_MID};"
            f"border-radius:0 6px 6px 0;padding:10px 16px;margin-bottom:10px'>"
            f"<span style='font-size:15px;font-weight:700;color:{BLUE_DARK}'>{team}</span>"
            f"&nbsp;&nbsp;"
            f"<span style='font-size:12px;color:#475569'>"
            f"Findings: <b>{total}</b> &nbsp;|&nbsp; "
            f"Critical: <b>{crit}</b> &nbsp;|&nbsp; "
            f"High: <b>{high}</b> &nbsp;|&nbsp; "
            f"CISA KEV: <b>{kev_cnt}</b>"
            f"</span></div>",
            unsafe_allow_html=True,
        )

        inv_cols = st.columns(2)

        # ── Vulnerability inventory ──
        with inv_cols[0]:
            st.markdown(
                '<div class="section-label">Vulnerability Inventory</div>',
                unsafe_allow_html=True)
            vuln_display = tdf[[
                "priority", "final_score", "title", "cve_id",
                "cvss", "epss_pct", "kev_label", "deadline", "solution",
            ]].rename(columns={
                "priority":    "Priority",
                "final_score": "Score",
                "title":       "Vulnerability",
                "cve_id":      "CVE",
                "cvss":        "CVSS",
                "epss_pct":    "EPSS %",
                "kev_label":   "KEV",
                "deadline":    "Deadline",
                "solution":    "Remediation Steps",
            })
            st.dataframe(
                vuln_display,
                use_container_width=True,
                height=min(56 + len(tdf) * 36, 340),
                hide_index=True,
            )

        # ── Asset inventory ──
        with inv_cols[1]:
            st.markdown(
                '<div class="section-label">Asset Inventory</div>',
                unsafe_allow_html=True)
            asset_grp = (
                tdf.groupby(["ip", "dns", "os", "exposure", "asset_criticality"])
                   .agg(
                       total=("final_score", "count"),
                       max_score=("final_score", "max"),
                       critical=("priority", lambda x: (x == "CRITICAL").sum()),
                       high=("priority",     lambda x: (x == "HIGH").sum()),
                       kev=("in_kev",        "sum"),
                   )
                   .reset_index()
                   .sort_values("max_score", ascending=False)
            )
            asset_display = asset_grp.rename(columns={
                "ip":                "Host IP",
                "dns":               "Hostname",
                "os":                "OS",
                "exposure":          "Exposure",
                "asset_criticality": "Criticality",
                "total":             "Vulns",
                "max_score":         "Max Score",
                "critical":          "Critical",
                "high":              "High",
                "kev":               "KEV",
            })
            st.dataframe(
                asset_display,
                use_container_width=True,
                height=min(56 + len(asset_grp) * 36, 340),
                hide_index=True,
            )

        # Export button — scoped to this team
        st.download_button(
            label=f"Export {team} — Vulnerability & Asset Inventory (Excel)",
            data=team_brief_excel(df, team),
            file_name=f"ctem_{team.replace(' ', '_').replace('/', '-')}"
                      f"_{date.today().isoformat()}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            key=f"dl_team_{team}",
        )

        st.markdown(
            "<hr style='border-color:#dbeafe;margin:20px 0 16px'>",
            unsafe_allow_html=True)


# ── TAB 3: BY ASSET ───────────────────────────────────────────────────────────

with tab_assets:

    # ── Asset risk summary table ──
    st.markdown('<div class="section-label">Asset Risk Summary</div>',
                unsafe_allow_html=True)

    asset_grp = (
        df.groupby(["ip", "dns", "os", "exposure", "asset_criticality"])
          .agg(
              total=("final_score", "count"),
              max_score=("final_score", "max"),
              avg_score=("final_score", "mean"),
              critical=("priority", lambda x: (x == "CRITICAL").sum()),
              high=("priority",     lambda x: (x == "HIGH").sum()),
              medium=("priority",   lambda x: (x == "MEDIUM").sum()),
              low=("priority",      lambda x: (x == "LOW").sum()),
              kev=("in_kev",        "sum"),
              owner_teams=("owner_team", lambda x: ", ".join(sorted(x.unique()))),
          )
          .reset_index()
          .sort_values("max_score", ascending=False)
    )
    asset_grp["avg_score"] = asset_grp["avg_score"].round(1)
    asset_grp["risk_tier"] = pd.cut(
        asset_grp["max_score"],
        bins=[0, 35, 55, 75, 100],
        labels=["Low", "Medium", "High", "Critical"],
        right=True,
    )

    st.dataframe(
        asset_grp.rename(columns={
            "ip":                "Host IP",
            "dns":               "Hostname",
            "os":                "OS",
            "exposure":          "Exposure",
            "asset_criticality": "Criticality",
            "total":             "Total Vulns",
            "max_score":         "Max Score",
            "avg_score":         "Avg Score",
            "critical":          "Critical",
            "high":              "High",
            "medium":            "Medium",
            "low":               "Low",
            "kev":               "KEV",
            "owner_teams":       "Owner Teams",
            "risk_tier":         "Risk Tier",
        }),
        use_container_width=True,
        height=340,
        hide_index=True,
    )

    st.markdown("<hr style='border-color:#dbeafe;margin:16px 0'>",
                unsafe_allow_html=True)

    # ── Per-host vulnerability detail ──
    st.markdown('<div class="section-label">Vulnerability Detail by Host</div>',
                unsafe_allow_html=True)

    # Iterate every unique host — show all findings without a dropdown
    hosts_sorted = (
        asset_grp.sort_values("max_score", ascending=False)["ip"].tolist()
    )

    for host_ip in hosts_sorted:
        host_row  = asset_grp[asset_grp["ip"] == host_ip].iloc[0]
        host_dns  = host_row["dns"]
        host_tier = str(host_row["risk_tier"])
        max_sc    = int(host_row["max_score"])
        host_vulns = (df[df["ip"] == host_ip]
                      .sort_values("final_score", ascending=False))

        tier_color = {
            "Critical": "#dc2626", "High": "#ea580c",
            "Medium": BLUE_MID,    "Low": "#16a34a",
        }.get(host_tier, BLUE_MID)

        with st.expander(
            f"{host_ip}  —  {host_dns}  |  Risk tier: {host_tier}  "
            f"|  Max score: {max_sc}  |  {len(host_vulns)} finding(s)",
            expanded=(host_tier in ("Critical", "High")),
        ):
            ec1, ec2 = st.columns([2, 1])

            with ec1:
                st.markdown(
                    '<div class="section-label">Vulnerabilities</div>',
                    unsafe_allow_html=True)
                host_display = host_vulns[[
                    "priority", "final_score", "title", "cve_id",
                    "cvss", "epss_pct", "kev_label", "owner_team",
                    "deadline", "solution",
                ]].rename(columns={
                    "priority":    "Priority",
                    "final_score": "Score",
                    "title":       "Vulnerability",
                    "cve_id":      "CVE",
                    "cvss":        "CVSS",
                    "epss_pct":    "EPSS %",
                    "kev_label":   "KEV",
                    "owner_team":  "Owner Team",
                    "deadline":    "Deadline",
                    "solution":    "Remediation Steps",
                })
                st.dataframe(
                    host_display,
                    use_container_width=True,
                    height=min(56 + len(host_vulns) * 36, 300),
                    hide_index=True,
                )

            with ec2:
                st.markdown(
                    '<div class="section-label">Host Details</div>',
                    unsafe_allow_html=True)
                st.markdown(
                    f"| Field | Value |\n|---|---|\n"
                    f"| OS | {host_row['os']} |\n"
                    f"| Exposure | {host_row['exposure'].upper()} |\n"
                    f"| Criticality | {host_row['asset_criticality'].upper()} |\n"
                    f"| Risk Tier | {host_tier} |\n"
                    f"| Max CTEM Score | {max_sc} |\n"
                    f"| Avg CTEM Score | {host_row['avg_score']} |\n"
                    f"| KEV Findings | {int(host_row['kev'])} |\n"
                    f"| Owner Teams | {host_row['owner_teams']} |"
                )

                # Score breakdown radar for the top-scoring finding on this host
                top_finding = host_vulns.iloc[0]
                st.markdown(
                    '<div class="section-label" style="margin-top:12px">'
                    'Top Finding — Score Breakdown</div>',
                    unsafe_allow_html=True)
                st.plotly_chart(
                    chart_score_radar(top_finding),
                    use_container_width=True,
                    config={"displayModeBar": False},
                )
