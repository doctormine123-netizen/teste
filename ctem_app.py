"""
CTEM Vulnerability Prioritization Engine — Streamlit App
=========================================================
All-in-one Python file: scoring engine + Qualys CSV parser + Streamlit UI.

Designed for internal teams to quickly understand WHAT to fix, WHO owns it,
and HOW to fix it — with exportable per-team remediation tickets.

Install & run:
    pip install streamlit pandas plotly openpyxl
    streamlit run ctem_app.py
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
import textwrap
from dataclasses import dataclass, asdict
from datetime import date, timedelta
from typing import Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# ══════════════════════════════════════════════════════════════════════════════
#  SCORING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

WEIGHTS = {
    "exploitability":    0.30,
    "asset_criticality": 0.25,
    "exposure":          0.20,
    "impact":            0.15,
    "threat_intel":      0.10,
}

CRIT_MAP   = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}
EXPOSE_MAP = {"internet": 10.0, "dmz": 7.5, "internal": 5.0, "isolated": 2.0}

# Deadline in calendar days per priority tier
DEADLINE_DAYS = {"CRITICAL": 3, "HIGH": 14, "MEDIUM": 30, "LOW": 90}

# Which team typically owns remediation per category
CATEGORY_TEAM = {
    "usi": "cord"
}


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
    # scored fields
    epss:              float
    in_kev:            bool
    final_score:       int
    priority:          str
    score_exploit:     float
    score_asset:       float
    score_exposure:    float
    score_impact:      float
    score_ti:          float
    # team / deadline
    owner_team:        str
    deadline:          str


def _infer_exposure(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        return "internal" if (addr.is_private or addr.is_loopback or addr.is_link_local) else "internet"
    except ValueError:
        return "internal"

def _owner_team(category: str) -> str:
    return CATEGORY_TEAM.get(category.lower().strip(), "Equipa de Segurança")

def _deadline(priority: str) -> str:
    days = DEADLINE_DAYS.get(priority, 90)
    return (date.today() + timedelta(days=days)).strftime("%Y-%m-%d")

def score_vuln(
    epss: str,in_kev: int, cvss: float, asset_criticality: str, exposure: str
) -> tuple:
    
    s_exp   = min(10.0, epss * 10 * (1.2 if in_kev else 1.0))
    s_asset = CRIT_MAP.get(asset_criticality, 5.0)
    s_expo  = EXPOSE_MAP.get(exposure, 5.0)
    s_imp   = min(10.0, cvss * 1.4)
    s_ti    = 10.0 if in_kev else (7.0 if epss > 0.5 else (4.0 if epss > 0.1 else 1.0))

    raw   = (s_exp  * WEIGHTS["exploitability"] +
             s_asset* WEIGHTS["asset_criticality"] +
             s_expo * WEIGHTS["exposure"] +
             s_imp  * WEIGHTS["impact"] +
             s_ti   * WEIGHTS["threat_intel"])

    score = round(raw * 10)
    priority = ("CRITICA" if score >= 75 else
                "MUITO MATERIAL"     if score >= 55 else
                "ALGO MATERIAL"   if score >= 35 else "NAO MATERIAL")

    return score, priority, epss, in_kev, s_exp, s_asset, s_expo, s_imp, s_ti


# ══════════════════════════════════════════════════════════════════════════════
#  QUALYS CSV PARSER
# ══════════════════════════════════════════════════════════════════════════════

ALIASES = {
    "ip":       ["ip"],
    "dns":      ["asset name"],
    "qid":      ["qid"],
    "cve":      ["cve id"],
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
        raise ValueError("Ficheiro invalido")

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
        cve   = cves[0] if cves else f"QID-{cell(row,'qid') or n}"

        sev_r = cell(row, "severity")
        sev   = int(sev_r) if sev_r.isdigit() else 0
        try:    cvss = float(cell(row, "cvss")) or sev * 1.9
        except: cvss = sev * 1.9
        cvss  = round(min(10.0, max(0.0, cvss)), 1)

        os_s  = cell(row, "os")
        port  = cell(row, "port")
        cat   = cell(row, "category")
        exp   = _infer_exposure(ip_s)

        sc, pr, epss, kev, se, sa, sx, si, st_ = score_vuln(cve, cvss, ac, exp)

        out.append(Vuln(
            id=n, ip=ip_s, dns=cell(row,"dns"), qid=cell(row,"qid"),
            cve_id=cve, all_cves=cves, cvss=cvss, severity=sev,
            title=cell(row,"title") or f"Vulnerability {cve}",
            os=os_s, port=port, solution=cell(row,"solution"),
            category=cat, asset_criticality=ac, exposure=exp,
            epss=epss, in_kev=kev, final_score=sc, priority=pr,
            score_exploit=se, score_asset=sa, score_exposure=sx,
            score_impact=si, score_ti=st_,
            owner_team=_owner_team(cat),
            deadline=_deadline(pr),
        ))
    return out


def vulns_to_df(vulns: list[Vuln]) -> pd.DataFrame:
    records = [asdict(v) for v in vulns]
    df = pd.DataFrame(records)
    df["epss_pct"] = (df["epss"] * 100).round(1)
    df["kev_label"] = df["in_kev"].map({True: "⚠ KEV", False: "—"})
    df["priority_order"] = df["priority"].map({"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3})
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
        out.to_excel(writer, sheet_name="All Findings", index=False)
        ws = writer.sheets["All Findings"]
        # Auto-width columns
        for col_cells in ws.columns:
            length = max(len(str(c.value or "")) for c in col_cells) + 4
            ws.column_dimensions[col_cells[0].column_letter].width = min(length, 60)
    return buf.getvalue()


def team_remediation_text(df: pd.DataFrame, team: str) -> str:
    tdf = df[df["owner_team"] == team].sort_values("priority_order")
    if tdf.empty:
        return ""
    lines = [
        f"REMEDIATION BRIEF — {team}",
        f"Generated: {date.today().isoformat()}",
        "=" * 60,
        f"Total findings assigned to your team: {len(tdf)}",
        "",
    ]
    for _, tier in tdf.groupby("priority", sort=False):
        pr = tier.iloc[0]["priority"]
        dl = tier.iloc[0]["deadline"]
        lines += [f"── {pr}  (deadline: {dl}) ──────────────────────────", ""]
        for _, r in tier.iterrows():
            lines += [
                f"  [{r['cve_id']}] {r['title']}",
                f"  Host: {r['ip']}  ({r['dns']})",
                f"  CVSS: {r['cvss']}  |  EPSS: {r['epss_pct']}%  |  CTEM Score: {r['final_score']}",
                f"  Fix:  {r['solution']}",
                "",
            ]
    return "\n".join(lines)


# ══════════════════════════════════════════════════════════════════════════════
#  STREAMLIT PAGE CONFIG & STYLES
# ══════════════════════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="CTEM CGD",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
/* ── Global ── */
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }

/* ── Priority badges ── */
.badge-CRITICAL { background:#ff1744; color:#fff; padding:2px 10px;
    border-radius:4px; font-weight:700; font-size:12px; letter-spacing:.06em; }
.badge-HIGH     { background:#ff6d00; color:#fff; padding:2px 10px;
    border-radius:4px; font-weight:700; font-size:12px; letter-spacing:.06em; }
.badge-MEDIUM   { background:#f9a825; color:#111; padding:2px 10px;
    border-radius:4px; font-weight:700; font-size:12px; letter-spacing:.06em; }
.badge-LOW      { background:#2e7d32; color:#fff; padding:2px 10px;
    border-radius:4px; font-weight:700; font-size:12px; letter-spacing:.06em; }

/* ── Metric cards ── */
[data-testid="metric-container"] {
    background: #f8f9fc;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 16px 20px;
}

/* ── Section headers ── */
.section-header {
    font-size: 13px; font-weight: 700; letter-spacing: .08em;
    color: #64748b; text-transform: uppercase; margin-bottom: 8px;
}

/* ── Ticket card ── */
.ticket-card {
    border-left: 4px solid #ff1744;
    background: #fff8f8;
    border-radius: 0 8px 8px 0;
    padding: 14px 18px;
    margin-bottom: 12px;
}
.ticket-card.HIGH   { border-color:#ff6d00; background:#fff8f4; }
.ticket-card.MEDIUM { border-color:#f9a825; background:#fffbf0; }
.ticket-card.LOW    { border-color:#2e7d32; background:#f0fff4; }

/* ── Sidebar ── */
section[data-testid="stSidebar"] { background: #0f172a; }
section[data-testid="stSidebar"] * { color: #cbd5e1 !important; }
section[data-testid="stSidebar"] .stSelectbox label,
section[data-testid="stSidebar"] .stMultiSelect label { color:#94a3b8 !important; }

/* ── Dataframe ── */
[data-testid="stDataFrame"] { border-radius: 8px; overflow: hidden; }

/* ── Tab styling ── */
.stTabs [data-baseweb="tab-list"] { gap: 4px; }
.stTabs [data-baseweb="tab"] {
    padding: 8px 20px; border-radius: 6px 6px 0 0;
    font-weight: 600; font-size: 13px;
}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS — CHART BUILDERS
# ══════════════════════════════════════════════════════════════════════════════

PRIORITY_COLORS = {
    "CRITICAL": "#ff1744",
    "HIGH":     "#ff6d00",
    "MEDIUM":   "#f9a825",
    "LOW":      "#2e7d32",
}


def chart_risk_donut(df: pd.DataFrame) -> go.Figure:
    counts = df["priority"].value_counts().reindex(["CRITICAL","HIGH","MEDIUM","LOW"], fill_value=0)
    fig = go.Figure(go.Pie(
        labels=counts.index, values=counts.values,
        hole=0.62, marker_colors=[PRIORITY_COLORS[p] for p in counts.index],
        textinfo="label+value", textfont_size=13,
        hovertemplate="<b>%{label}</b><br>%{value} findings<br>%{percent}<extra></extra>",
    ))
    fig.update_layout(
        showlegend=False, margin=dict(t=10,b=10,l=10,r=10),
        height=220, paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def chart_score_histogram(df: pd.DataFrame) -> go.Figure:
    fig = px.histogram(
        df, x="final_score", nbins=20,
        color="priority",
        color_discrete_map=PRIORITY_COLORS,
        category_orders={"priority": ["CRITICAL","HIGH","MEDIUM","LOW"]},
        labels={"final_score": "CTEM Score", "count": "Findings"},
        template="simple_white",
    )
    fig.update_layout(
        height=240, bargap=0.05, showlegend=False,
        margin=dict(t=10,b=30,l=30,r=10),
        paper_bgcolor="rgba(0,0,0,0)",
        xaxis_title="CTEM Score (0-100)", yaxis_title="Count",
    )
    return fig


def chart_team_burden(df: pd.DataFrame) -> go.Figure:
    grp = (df.groupby(["owner_team","priority"])
             .size().reset_index(name="count"))
    fig = px.bar(
        grp, x="owner_team", y="count", color="priority",
        color_discrete_map=PRIORITY_COLORS,
        category_orders={"priority": ["CRITICAL","HIGH","MEDIUM","LOW"]},
        labels={"owner_team":"Team","count":"Findings","priority":"Priority"},
        template="simple_white",
    )
    fig.update_layout(
        height=300, xaxis_tickangle=-30, bargap=0.25,
        margin=dict(t=10,b=80,l=30,r=10),
        paper_bgcolor="rgba(0,0,0,0)",
        legend=dict(orientation="h", yanchor="bottom", y=1, x=0),
    )
    return fig


def chart_epss_cvss_scatter(df: pd.DataFrame) -> go.Figure:
    fig = px.scatter(
        df, x="cvss", y="epss_pct",
        size="final_score", color="priority",
        color_discrete_map=PRIORITY_COLORS,
        hover_name="title",
        hover_data={"cve_id": True, "ip": True, "final_score": True,
                    "epss_pct": ":.1f", "cvss": True},
        labels={"cvss":"CVSS Score","epss_pct":"EPSS %","final_score":"CTEM Score"},
        template="simple_white",
        size_max=28,
    )
    fig.add_hline(y=50, line_dash="dot", line_color="#94a3b8",
                  annotation_text="EPSS 50%", annotation_position="right")
    fig.add_vline(x=7.0, line_dash="dot", line_color="#94a3b8",
                  annotation_text="CVSS 7.0", annotation_position="top")
    fig.update_layout(
        height=350, margin=dict(t=20,b=40,l=40,r=20),
        paper_bgcolor="rgba(0,0,0,0)",
        legend=dict(orientation="h", yanchor="bottom", y=1, x=0),
    )
    return fig


def chart_score_breakdown_radar(row: pd.Series) -> go.Figure:
    cats  = ["Exploitability","Asset Criticality","Exposure","Impact","Threat Intel"]
    vals  = [row["score_exploit"], row["score_asset"], row["score_exposure"],
             row["score_impact"],  row["score_ti"]]
    vals += [vals[0]]
    cats += [cats[0]]
    color = PRIORITY_COLORS.get(row["priority"], "#666")
    fig   = go.Figure(go.Scatterpolar(
        r=vals, theta=cats, fill="toself",
        fillcolor=color.replace(")",",0.15)").replace("rgb","rgba") if "rgb" in color else color+"28",
        line=dict(color=color, width=2),
    ))
    fig.update_layout(
        polar=dict(radialaxis=dict(visible=True, range=[0,10], tickfont_size=9)),
        showlegend=False, height=260,
        margin=dict(t=20, b=20, l=30, r=30),
        paper_bgcolor="rgba(0,0,0,0)",
    )
    return fig


def chart_exposure_heatmap(df: pd.DataFrame) -> go.Figure:
    grp = (df.groupby(["exposure","priority"])
             .size().reset_index(name="count"))
    pivot = grp.pivot(index="exposure", columns="priority", values="count").fillna(0)
    for col in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if col not in pivot.columns:
            pivot[col] = 0
    pivot = pivot[["CRITICAL","HIGH","MEDIUM","LOW"]]
    pivot = pivot.reindex(["internet","dmz","internal","isolated"], fill_value=0)

    fig = go.Figure(go.Heatmap(
        z=pivot.values, x=pivot.columns.tolist(), y=pivot.index.tolist(),
        colorscale=[[0,"#f0fdf4"],[0.33,"#fef9c3"],[0.66,"#ffedd5"],[1,"#fee2e2"]],
        text=pivot.values.astype(int), texttemplate="%{text}",
        showscale=False,
    ))
    fig.update_layout(
        height=200, margin=dict(t=10,b=30,l=80,r=10),
        xaxis_title="Priority", yaxis_title="Exposure Zone",
        paper_bgcolor="rgba(0,0,0,0)",
    )
    return fig


# ══════════════════════════════════════════════════════════════════════════════
#  SIDEBAR — LOAD DATA & FILTERS
# ══════════════════════════════════════════════════════════════════════════════

with st.sidebar:
    st.markdown("## CTEM Engine")
    st.markdown("---")

    st.markdown("### Load Report")
    uploaded = st.file_uploader("Upload Qualys CSV", type=["csv"], label_visibility="collapsed")

    if st.button("Load Demo Dataset", use_container_width=True):
        st.session_state["demo_loaded"] = True
        uploaded = None

    st.markdown("---")

    # Only show filters when data is present
    if "df" in st.session_state:
        df_all = st.session_state["df"]

        st.markdown("### Filters")

        priority_filter = st.multiselect(
            "Priority", ["CRITICAL","HIGH","MEDIUM","LOW"],
            default=["CRITICAL","HIGH","MEDIUM","LOW"],
        )
        team_filter = st.multiselect(
            "Owner Team", sorted(df_all["owner_team"].unique()),
            default=list(df_all["owner_team"].unique()),
        )
        exposure_filter = st.multiselect(
            "Exposure Zone", sorted(df_all["exposure"].unique()),
            default=list(df_all["exposure"].unique()),
        )

        st.markdown("---")
        st.markdown("### Exportar Dados")
        dl_excel = st.download_button(
            "Download Report Excel ",
            data=df_to_excel(df_all),
            file_name=f"ctem_report_{date.today().isoformat()}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True,
        )

        teams = sorted(df_all["owner_team"].unique())
        sel_team_export = st.selectbox("Team brief for:", teams)
        brief_text = team_remediation_text(df_all, sel_team_export)
        st.download_button(
            f"⬇ {sel_team_export} Brief (.txt)",
            data=brief_text,
            file_name=f"remediation_{sel_team_export.replace(' ','_')}_{date.today().isoformat()}.txt",
            mime="text/plain",
            use_container_width=True,
        )

        st.markdown("---")
        st.caption(f"Report date: **{date.today().isoformat()}**")
        st.caption(f"Total findings: **{len(df_all)}**")


# ══════════════════════════════════════════════════════════════════════════════
#  LOAD / PARSE DATA
# ══════════════════════════════════════════════════════════════════════════════

if uploaded is not None:
    try:
        text = uploaded.read().decode("utf-8", errors="replace")
        vulns = parse_csv(text)
        st.session_state["df"] = vulns_to_df(vulns)
        st.session_state["demo_loaded"] = False
    except Exception as e:
        st.error(f"Parse error: {e}")
        st.stop()

elif st.session_state.get("demo_loaded"):
    vulns = parse_csv(DEMO_CSV)
    st.session_state["df"] = vulns_to_df(vulns)

if "df" not in st.session_state:
    # ── Landing ──
    st.markdown("## 🛡 CTEM Vulnerability Prioritization Engine")
    st.markdown(
        "Upload a **Qualys CSV** report or load the demo dataset to begin. "
        "The engine scores every finding using a CTEM-aligned model and routes "
        "remediation tasks to the right team."
    )
    col1, col2, col3 = st.columns(3)
    with col1:
        st.info("**📊 Dashboard**\n\nRisk overview, distribution charts, and exposure heatmap")
    with col2:
        st.info("**🎯 Findings**\n\nSortable table with per-CVE drill-down and score breakdown")
    with col3:
        st.info("**👥 By Team**\n\nRemedy queue per team — who does what by when")
    st.markdown("---")
    st.markdown("### Scoring Methodology")
    method_cols = st.columns(5)
    for col, (label, pct, desc) in zip(method_cols, [
        ("Exploitability", "30%", "EPSS × KEV boost"),
        ("Asset Criticality", "25%", "Business importance"),
        ("Network Exposure", "20%", "Internet vs isolated"),
        ("CVSS Impact", "15%", "CIA triad impact"),
        ("Threat Intel", "10%", "Active exploitation"),
    ]):
        col.metric(label, pct, desc)
    st.stop()


# ══════════════════════════════════════════════════════════════════════════════
#  APPLY FILTERS
# ══════════════════════════════════════════════════════════════════════════════

df_all = st.session_state["df"]

# Build filtered view from sidebar selections (sidebar only exists when df is loaded)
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
    df = df_all.copy()   # filters not yet rendered


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN HEADER
# ══════════════════════════════════════════════════════════════════════════════

st.markdown(
    "<h2 style='margin-bottom:0'>CTEM CGD</h2>"
    "<p style='color:#64748b;margin-top:4px'>CTEM scoring | team remediation </p>",
    unsafe_allow_html=True,
)

# KPI row
k1, k2, k3, k4, k5, k6 = st.columns(6)
k1.metric("Total de vulnerabilidades",  len(df))
k2.metric("Crítica",     int((df["priority"]=="CRITICAL").sum()))
k3.metric("Muito Material",         int((df["priority"]=="HIGH").sum()))
k4.metric("Algo Material",       int((df["priority"]=="MEDIUM").sum()))
k5.metric("Não Material",          int((df["priority"]=="LOW").sum()))
k6.metric("⚠ CISA KEV",     int(df["in_kev"].sum()))

st.markdown("---")


# ══════════════════════════════════════════════════════════════════════════════
#  TABS
# ══════════════════════════════════════════════════════════════════════════════

tab_dash, tab_findings, tab_teams, tab_assets, tab_remediation = st.tabs([
    "Dashboard",
    "Findings",
    "Por equipa",
    "Por ativo",
    "Planeamento",
])


# ── TAB 1: DASHBOARD ──────────────────────────────────────────────────────────

with tab_dash:
    r1c1, r1c2, r1c3 = st.columns([1, 1.6, 1.6])

    with r1c1:
        st.markdown('<div class="section-header">Risk Distribution</div>', unsafe_allow_html=True)
        st.plotly_chart(chart_risk_donut(df), use_container_width=True, config={"displayModeBar":False})

    with r1c2:
        st.markdown('<div class="section-header">CTEM Score Distribution</div>', unsafe_allow_html=True)
        st.plotly_chart(chart_score_histogram(df), use_container_width=True, config={"displayModeBar":False})

    with r1c3:
        st.markdown('<div class="section-header">Exposure Zone × Priority Heatmap</div>', unsafe_allow_html=True)
        st.plotly_chart(chart_exposure_heatmap(df), use_container_width=True, config={"displayModeBar":False})

    st.markdown("---")
    r2c1, r2c2 = st.columns([1.4, 1])

    with r2c1:
        st.markdown('<div class="section-header">CVSS vs EPSS — bubble = CTEM Score</div>', unsafe_allow_html=True)
        st.plotly_chart(chart_epss_cvss_scatter(df), use_container_width=True, config={"displayModeBar":False})

    with r2c2:
        st.markdown('<div class="section-header">Remediation Burden by Team</div>', unsafe_allow_html=True)
        st.plotly_chart(chart_team_burden(df), use_container_width=True, config={"displayModeBar":False})

    st.markdown("---")
    st.markdown('<div class="section-header">🔥 Top 10 — Immediate Action Required</div>', unsafe_allow_html=True)
    top10 = df.nsmallest(10, "priority_order").sort_values("final_score", ascending=False).head(10)
    for _, row in top10.iterrows():
        kev_tag = "⚠ KEV" if row["in_kev"] else ""
        with st.container():
            c1, c2, c3, c4, c5 = st.columns([0.6, 3, 0.7, 0.7, 1.4])
            c1.markdown(
                f'<span class="badge-{row["priority"]}">{row["priority"]}</span>',
                unsafe_allow_html=True,
            )
            c2.markdown(f"**{row['title']}**  \n`{row['cve_id']}` · {row['ip']}")
            c3.markdown(f"CVSS **{row['cvss']}**")
            c4.markdown(f"EPSS **{row['epss_pct']}%** {kev_tag}")
            c5.markdown(f"Deadline **{row['deadline']}** · {row['owner_team']}")
        st.divider()


# ── TAB 2: FINDINGS ───────────────────────────────────────────────────────────

with tab_findings:
    search = st.text_input(" Search CVE, host, title, category…", "")

    fdf = df.copy()
    if search:
        q   = search.lower()
        msk = (
            fdf["title"].str.lower().str.contains(q, na=False) |
            fdf["cve_id"].str.lower().str.contains(q, na=False) |
            fdf["ip"].str.contains(q, na=False) |
            fdf["dns"].str.lower().str.contains(q, na=False) |
            fdf["category"].str.lower().str.contains(q, na=False)
        )
        fdf = fdf[msk]

    sort_col = st.selectbox(
        "Sort by", ["CTEM Score ↓","CVSS ↓","EPSS ↓","Priority"],
        label_visibility="collapsed",
    )
    if sort_col == "CTEM Score ↓":   fdf = fdf.sort_values("final_score", ascending=False)
    elif sort_col == "CVSS ↓":       fdf = fdf.sort_values("cvss", ascending=False)
    elif sort_col == "EPSS ↓":       fdf = fdf.sort_values("epss", ascending=False)
    else:                             fdf = fdf.sort_values("priority_order")

    st.caption(f"{len(fdf)} findings shown")

    # Compact table
    display_df = fdf[[
        "priority","final_score","title","cve_id","ip","dns",
        "cvss","epss_pct","kev_label","owner_team","deadline",
    ]].rename(columns={
        "priority":"Priority","final_score":"Score","title":"Vulnerability",
        "cve_id":"CVE","ip":"Host","dns":"Hostname","cvss":"CVSS",
        "epss_pct":"EPSS %","kev_label":"KEV","owner_team":"Team","deadline":"Deadline",
    })
    st.dataframe(display_df, use_container_width=True, height=420, hide_index=True)

    st.markdown("---")
    st.markdown("### 🔎 Finding Detail")
    cve_options = ["— select —"] + fdf["cve_id"].tolist()
    chosen_cve = st.selectbox("Select finding", cve_options, label_visibility="collapsed")

    if chosen_cve != "— select —":
        row = fdf[fdf["cve_id"] == chosen_cve].iloc[0]
        dc1, dc2 = st.columns([1.2, 1])

        with dc1:
            st.markdown(
                f'<span class="badge-{row["priority"]}">{row["priority"]}</span>&nbsp;&nbsp;'
                f'<b style="font-size:17px">{row["title"]}</b>',
                unsafe_allow_html=True,
            )
            st.markdown(f"`{row['cve_id']}`  ·  CTEM Score **{row['final_score']} / 100**")
            if row["in_kev"]:
                st.error("⚠ This CVE is listed in the CISA Known Exploited Vulnerabilities catalog.")

            info_cols = st.columns(3)
            info_cols[0].metric("CVSS",  row["cvss"])
            info_cols[1].metric("EPSS",  f"{row['epss_pct']}%")
            info_cols[2].metric("Score", row["final_score"])

            st.markdown("**Host details**")
            st.markdown(
                f"| Field | Value |\n|---|---|\n"
                f"| IP | `{row['ip']}` |\n"
                f"| Hostname | `{row['dns']}` |\n"
                f"| OS | {row['os']} |\n"
                f"| Port | {row['port'] or 'N/A'} |\n"
                f"| Exposure | {row['exposure'].upper()} |\n"
                f"| Asset Criticality | {row['asset_criticality'].upper()} |"
            )

            st.markdown("**Remediation**")
            st.success(f"**Owner Team:** {row['owner_team']}  ·  **Deadline:** {row['deadline']}")
            st.markdown(f"> {row['solution']}")

        with dc2:
            st.markdown("**CTEM Score Breakdown**")
            st.plotly_chart(chart_score_breakdown_radar(row), use_container_width=True, config={"displayModeBar":False})
            breakdown = {
                "Exploitability":   row["score_exploit"],
                "Asset Criticality": row["score_asset"],
                "Exposure":         row["score_exposure"],
                "Impact":           row["score_impact"],
                "Threat Intel":     row["score_ti"],
            }
            for label, val in breakdown.items():
                bar_pct = int(val / 10 * 100)
                bar_color = "#ff1744" if val >= 8 else "#ff6d00" if val >= 6 else "#f9a825" if val >= 4 else "#2e7d32"
                st.markdown(
                    f"<div style='display:flex;justify-content:space-between;font-size:12px;"
                    f"margin-bottom:2px'><span>{label}</span><span><b>{val}</b>/10</span></div>"
                    f"<div style='background:#f1f5f9;border-radius:4px;height:6px;margin-bottom:8px'>"
                    f"<div style='width:{bar_pct}%;background:{bar_color};height:100%;border-radius:4px'></div></div>",
                    unsafe_allow_html=True,
                )


# ── TAB 3: BY TEAM ────────────────────────────────────────────────────────────

with tab_teams:
    teams = sorted(df["owner_team"].unique())
    if not teams:
        st.info("No findings match current filters.")
        st.stop()

    selected_team = st.selectbox("View queue for team:", teams)
    tdf = df[df["owner_team"] == selected_team].sort_values(["priority_order","final_score"], ascending=[True,False])

    tc1, tc2, tc3, tc4 = st.columns(4)
    tc1.metric("Total",    len(tdf))
    tc2.metric("Critical", int((tdf["priority"]=="CRITICAL").sum()), delta=None)
    tc3.metric("High",     int((tdf["priority"]=="HIGH").sum()))
    tc4.metric("KEV",      int(tdf["in_kev"].sum()))

    st.markdown("---")

    for priority in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        pgroup = tdf[tdf["priority"] == priority]
        if pgroup.empty:
            continue
        deadline = pgroup.iloc[0]["deadline"]
        color    = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}[priority]
        with st.expander(
            f"{color} **{priority}** — {len(pgroup)} finding(s) — Fix by **{deadline}**",
            expanded=(priority in ["CRITICAL","HIGH"]),
        ):
            for _, row in pgroup.iterrows():
                kev_badge = " `KEV`" if row["in_kev"] else ""
                st.markdown(
                    f"<div class='ticket-card {priority}'>"
                    f"<b>{row['title']}</b>{kev_badge}<br>"
                    f"<code>{row['cve_id']}</code> &nbsp;·&nbsp; "
                    f"Host: <code>{row['ip']}</code> ({row['dns']})<br>"
                    f"CVSS <b>{row['cvss']}</b> &nbsp;·&nbsp; "
                    f"EPSS <b>{row['epss_pct']}%</b> &nbsp;·&nbsp; "
                    f"CTEM Score <b>{row['final_score']}</b><br>"
                    f"<b>Fix:</b> {row['solution']}"
                    f"</div>",
                    unsafe_allow_html=True,
                )

    st.markdown("---")
    brief = team_remediation_text(df_all, selected_team)
    st.download_button(
        f"⬇ Download {selected_team} Remediation Brief",
        data=brief,
        file_name=f"remediation_{selected_team.replace(' ','_')}.txt",
        mime="text/plain",
    )


# ── TAB 4: BY ASSET ───────────────────────────────────────────────────────────

with tab_assets:
    st.markdown('<div class="section-header">Risk concentration per host</div>', unsafe_allow_html=True)

    asset_grp = (
        df.groupby(["ip","dns","os","exposure","asset_criticality"])
          .agg(
              total=("final_score","count"),
              max_score=("final_score","max"),
              critical=("priority", lambda x: (x=="CRITICAL").sum()),
              high=("priority",     lambda x: (x=="HIGH").sum()),
              kev=("in_kev",        "sum"),
              avg_score=("final_score","mean"),
          )
          .reset_index()
          .sort_values("max_score", ascending=False)
    )
    asset_grp["avg_score"] = asset_grp["avg_score"].round(1)
    asset_grp["risk_tier"] = pd.cut(
        asset_grp["max_score"], bins=[0,35,55,75,100],
        labels=["LOW","MEDIUM","HIGH","CRITICAL"], right=True,
    )

    st.dataframe(
        asset_grp.rename(columns={
            "ip":"Host IP","dns":"Hostname","os":"OS",
            "exposure":"Exposure","asset_criticality":"Criticality",
            "total":"Vulns","max_score":"Max Score","critical":"Critical",
            "high":"High","kev":"KEV","avg_score":"Avg Score","risk_tier":"Risk Tier",
        }),
        use_container_width=True, height=380, hide_index=True,
    )

    st.markdown("---")
    st.markdown('<div class="section-header">Select host for finding detail</div>', unsafe_allow_html=True)
    host_list = ["— all —"] + sorted(df["ip"].unique())
    chosen_host = st.selectbox("Host", host_list, label_visibility="collapsed")

    host_df = df if chosen_host == "— all —" else df[df["ip"] == chosen_host]
    host_df = host_df.sort_values("final_score", ascending=False)

    st.dataframe(
        host_df[[
            "priority","final_score","title","cve_id","cvss",
            "epss_pct","kev_label","category","solution",
        ]].rename(columns={
            "priority":"Priority","final_score":"Score","title":"Vulnerability",
            "cve_id":"CVE","cvss":"CVSS","epss_pct":"EPSS %",
            "kev_label":"KEV","category":"Category","solution":"Fix",
        }),
        use_container_width=True, height=300, hide_index=True,
    )


# ── TAB 5: REMEDIATION PLANNER ────────────────────────────────────────────────

with tab_remediation:
    st.markdown("### 📋 Phased Remediation Roadmap")
    st.markdown(
        "Below is the full remediation plan ordered by CTEM priority. "
        "Each phase maps to a calendar deadline. "
        "Use the filters in the sidebar to scope by team or exposure zone, "
        "then export a tailored brief."
    )

    phase_meta = {
        "CRITICAL": ("Phase 1 — Immediate",   "0–72 hours",  "#ff1744"),
        "HIGH":     ("Phase 2 — Urgent",      "1–2 weeks",   "#ff6d00"),
        "MEDIUM":   ("Phase 3 — Scheduled",   "1 month",     "#f9a825"),
        "LOW":      ("Phase 4 — Backlog",      "Quarterly",   "#2e7d32"),
    }

    for priority, (phase, window, color) in phase_meta.items():
        pgroup = df[df["priority"] == priority].sort_values("final_score", ascending=False)
        if pgroup.empty:
            continue
        deadline = pgroup.iloc[0]["deadline"]

        st.markdown(
            f"<div style='border-left:4px solid {color};padding:8px 16px;"
            f"background:#fafafa;border-radius:0 8px 8px 0;margin-bottom:8px'>"
            f"<b style='color:{color};font-size:15px'>{phase}</b>"
            f"&nbsp;&nbsp;<span style='color:#64748b;font-size:13px'>"
            f"Window: {window} &nbsp;·&nbsp; Deadline: {deadline} &nbsp;·&nbsp; "
            f"{len(pgroup)} finding(s)</span></div>",
            unsafe_allow_html=True,
        )

        st.dataframe(
            pgroup[[
                "final_score","title","cve_id","ip","owner_team",
                "cvss","epss_pct","kev_label","solution",
            ]].rename(columns={
                "final_score":"Score","title":"Vulnerability","cve_id":"CVE",
                "ip":"Host","owner_team":"Assigned Team","cvss":"CVSS",
                "epss_pct":"EPSS %","kev_label":"KEV","solution":"Remediation Action",
            }),
            use_container_width=True,
            height=min(60 + len(pgroup) * 36, 320),
            hide_index=True,
        )
        st.markdown("")

    st.markdown("---")
    st.markdown("### 📊 Remediation Progress Tracker")
    st.markdown("_Mark findings as resolved below to track remediation progress._")

    if "resolved" not in st.session_state:
        st.session_state["resolved"] = set()

    prog_cols = st.columns([3, 1])
    with prog_cols[0]:
        for _, row in df.sort_values("priority_order").head(20).iterrows():
            key = f"resolve_{row['id']}"
            checked = st.checkbox(
                f"[{row['priority']}] {row['title']} — `{row['cve_id']}` — {row['ip']}",
                value=(row["id"] in st.session_state["resolved"]),
                key=key,
            )
            if checked:
                st.session_state["resolved"].add(row["id"])
            else:
                st.session_state["resolved"].discard(row["id"])

    with prog_cols[1]:
        resolved_count = len(st.session_state["resolved"])
        total          = len(df)
        pct            = int(resolved_count / total * 100) if total else 0
        st.metric("Resolved", f"{resolved_count}/{total}")
        st.metric("Progress",  f"{pct}%")
        if resolved_count > 0:
            st.progress(pct / 100)
