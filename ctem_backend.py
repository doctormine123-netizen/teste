"""
CTEM Vulnerability Prioritization Engine — Python Backend
==========================================================
FastAPI server that exposes the full scoring pipeline:
  POST /api/parse        — parse Qualys CSV → structured vulnerability list
  POST /api/score        — compute CTEM scores for a list of vulnerabilities
  POST /api/score-single — recompute score for one vulnerability (context overrides)
  GET  /api/demo         — return demo dataset pre-scored
  GET  /api/health       — liveness probe

Run with:
  pip install fastapi uvicorn python-multipart
  uvicorn ctem_backend:app --reload --port 8000
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
from dataclasses import dataclass, field, asdict
from typing import Optional

from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# ─── App setup ───────────────────────────────────────────────────────────────

app = FastAPI(title="CTEM Priority Engine", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # tighten to your UI origin in production
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Pesos do score CTEM ─────────────────────────────────────────────────────

WEIGHTS = {
    "exploitability":   0.30,  # EPSS × KEV boost
    "asset_criticality": 0.25, # Business impact of host
    "exposure":         0.20,  # Network exposure / attack surface
    "impact":           0.15,  # CVSS-derived impact
    "threat_intel":     0.10,  # Active exploitation signals
}

CRIT_MAP   = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}
EXPOSE_MAP = {"internet": 10.0, "dmz": 7.5, "internal": 5.0, "isolated": 2.0} # Perimetros

# ─── Domain Models ───────────────────────────────────────────────────────────

@dataclass
class ScoreBreakdown:
    exploitability:    float
    asset_criticality: float
    exposure:          float
    impact:            float
    threat_intel:      float

@dataclass
class ScoredVuln:
    # raw fields
    id:               int
    ip:               str
    dns:              str
    qid:              str
    cve_id:           str
    all_cves:         list[str]
    cvss:             float
    severity:         int
    title:            str
    os:               str
    port:             str
    solution:         str
    category:         str
    asset_criticality: str
    exposure:         str
    epss:             float
    in_kev:           bool
    final_score:      int
    priority:         str
    breakdown:        ScoreBreakdown

# ─── Pure Functions ───────────────────────────────────────────────────────────

def compute_ctem_score(
    cvss: float,
    asset_criticality: str,
    exposure: int,
) -> tuple[int, str, float, bool, ScoreBreakdown]:
    """Core CTEM scoring engine.

    Returns (final_score, priority, epss, in_kev, breakdown).

    Algorithm:
      exploitScore  = EPSS × 10 × (1.2 if KEV else 1.0), capped at 10
      assetScore    = CRIT_MAP[asset_criticality]
      exposureScore = EXPOSE_MAP[exposure]
      impactScore   = min(10, cvss × 1.4)          # approximation of CVSS impact
      tiScore       = 10 (KEV) | 7 (EPSS>0.5) | 4 (EPSS>0.1) | 1
      raw           = Σ wᵢ sᵢ
      final_score   = round(raw × 10)   → 0-100
    """
    epss   = get_epss(cve_id)
    in_kev = cve_id in KNOWN_EXPLOITED

    exploit_score  = min(10.0, epss * 10 * (1.2 if in_kev else 1.0))
    asset_score    = CRIT_MAP.get(asset_criticality, 5.0)
    exposure_score = EXPOSE_MAP.get(exposure, 5.0)
    impact_score   = min(10.0, cvss * 1.4)
    ti_score       = 10.0 if in_kev else (7.0 if epss > 0.5 else (4.0 if epss > 0.1 else 1.0))

    raw = (
        exploit_score  * WEIGHTS["exploitability"] +
        asset_score    * WEIGHTS["asset_criticality"] +
        exposure_score * WEIGHTS["exposure"] +
        impact_score   * WEIGHTS["impact"] +
        ti_score       * WEIGHTS["threat_intel"]
    )

    final_score = round(raw * 10)
    priority = (
        "CRITICAL" if final_score >= 75 else
        "HIGH"     if final_score >= 55 else
        "MEDIUM"   if final_score >= 35 else
        "LOW"
    )

    breakdown = ScoreBreakdown(
        exploitability    = round(exploit_score,  2),
        asset_criticality = round(asset_score,    2),
        exposure          = round(exposure_score, 2),
        impact            = round(impact_score,   2),
        threat_intel      = round(ti_score,       2),
    )

    return final_score, priority, epss, in_kev, breakdown


# ─── Qualys CSV Parser ────────────────────────────────────────────────────────

# Maps our internal field names → candidate column header substrings (case-insensitive)
COLUMN_ALIASES: dict[str, list[str]] = {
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


def _find_col(header: list[str], aliases: list[str]) -> int:
    """Return index of first header column matching any alias substring."""
    for alias in aliases:
        for i, h in enumerate(header):
            if alias in h:
                return i
    return -1


def parse_qualys_csv(raw_text: str) -> list[ScoredVuln]:
    """Parse a Qualys vulnerability report CSV and return fully scored findings."""
    reader = csv.reader(io.StringIO(raw_text.strip()))
    rows = list(reader)
    if len(rows) < 2:
        raise ValueError("CSV must have a header row and at least one data row.")

    header = [h.strip().lower() for h in rows[0]]
    cols = {field: _find_col(header, aliases) for field, aliases in COLUMN_ALIASES.items()}

    def cell(row: list[str], field: str) -> str:
        idx = cols[field]
        return row[idx].strip() if idx != -1 and idx < len(row) else ""

    results: list[ScoredVuln] = []

    for row_num, row in enumerate(rows[1:], start=1):
        if not any(row):
            continue  # skip blank lines

        ip_str  = cell(row, "ip")
        dns_str = cell(row, "dns")
        qid_str = cell(row, "qid")

        # CVE extraction — handle multiple CVEs in one cell (semicolon or space separated)
        cve_raw  = cell(row, "cve")
        all_cves = re.findall(r"CVE-\d{4}-\d+", cve_raw, re.IGNORECASE)
        all_cves = [c.upper() for c in all_cves]
        cve_id   = all_cves[0] if all_cves else f"QID-{qid_str or row_num}"

        # CVSS — fallback to Qualys severity × 1.9 when absent
        severity_raw = cell(row, "severity")
        severity     = int(severity_raw) if severity_raw.isdigit() else 0
        try:
            cvss = float(cell(row, "cvss")) or severity * 1.9
        except ValueError:
            cvss = severity * 1.9
        cvss = round(min(10.0, max(0.0, cvss)), 1)

        os_str   = cell(row, "os")
        port_str = cell(row, "port")

        asset_criticality = infer_asset_criticality(os_str, port_str)
        exposure          = infer_exposure(ip_str)

        final_score, priority, epss, in_kev, breakdown = compute_ctem_score(
            cve_id, cvss, asset_criticality, exposure
        )

        results.append(ScoredVuln(
            id=row_num,
            ip=ip_str,
            dns=dns_str,
            qid=qid_str,
            cve_id=cve_id,
            all_cves=all_cves,
            cvss=cvss,
            severity=severity,
            title=cell(row, "title") or f"Vulnerability {cve_id}",
            os=os_str,
            port=port_str,
            solution=cell(row, "solution"),
            category=cell(row, "category"),
            asset_criticality=asset_criticality,
            exposure=exposure,
            epss=epss,
            in_kev=in_kev,
            final_score=final_score,
            priority=priority,
            breakdown=breakdown,
        ))

    return results


# ─── Pydantic Request / Response Schemas ─────────────────────────────────────

class VulnIn(BaseModel):
    id:                int
    cve_id:            str
    cvss:              float
    asset_criticality: str
    exposure:          str

class ScoreOverrideRequest(BaseModel):
    vuln: VulnIn

# ─── API Endpoints ────────────────────────────────────────────────────────────

def _serialize(v: ScoredVuln) -> dict:
    d = asdict(v)
    # Rename snake_case → camelCase for the React frontend
    def to_camel(s: str) -> str:
        parts = s.split("_")
        return parts[0] + "".join(p.title() for p in parts[1:])
    return {to_camel(k): val for k, val in d.items()}


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "CTEM Priority Engine"}


@app.post("/api/parse")
async def parse_report(file: UploadFile = File(...)):
    """Accept a Qualys CSV upload, parse and score all findings."""
    if not file.filename.endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files are supported.")
    content = await file.read()
    try:
        text = content.decode("utf-8", errors="replace")
        vulns = parse_qualys_csv(text)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"count": len(vulns), "vulnerabilities": [_serialize(v) for v in vulns]}


@app.post("/api/score")
async def score_list(vulns: list[VulnIn]):
    """Re-score an array of vulnerabilities (e.g. after bulk context changes)."""
    results = []
    for v in vulns:
        fs, pr, epss, kev, bd = compute_ctem_score(
            v.cve_id, v.cvss, v.asset_criticality, v.exposure
        )
        results.append({
            "id":            v.id,
            "finalScore":    fs,
            "priority":      pr,
            "epss":          epss,
            "inKev":         kev,
            "breakdown": {
                "exploitability":   bd.exploitability,
                "assetCriticality": bd.asset_criticality,
                "exposure":         bd.exposure,
                "impact":           bd.impact,
                "threatIntel":      bd.threat_intel,
            },
        })
    return results


@app.post("/api/score-single")
def score_single(req: ScoreOverrideRequest):
    """Recompute score for one vulnerability — used by the inline context overrides."""
    v = req.vuln
    fs, pr, epss, kev, bd = compute_ctem_score(
        v.cve_id, v.cvss, v.asset_criticality, v.exposure
    )
    return {
        "id":         v.id,
        "finalScore": fs,
        "priority":   pr,
        "epss":       epss,
        "inKev":      kev,
        "breakdown": {
            "exploitability":   bd.exploitability,
            "assetCriticality": bd.asset_criticality,
            "exposure":         bd.exposure,
            "impact":           bd.impact,
            "threatIntel":      bd.threat_intel,
        },
    }

@app.get("/api/demo")
def get_demo():
    """Return the pre-scored demo dataset — no file upload needed."""
    vulns = parse_qualys_csv(DEMO_CSV)
    return {"count": len(vulns), "vulnerabilities": [_serialize(v) for v in vulns]}
