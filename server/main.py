import os
import json
import sqlite3
from datetime import datetime
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
import uvicorn

app = FastAPI(title="SecureFlow Dashboard Server")

DB_PATH = "secureflow.db"

# Initialize SQLite database
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        target_dir TEXT,
        total_findings INTEGER,
        score INTEGER,
        status TEXT,
        reasons TEXT,
        counts TEXT,
        scanner_counts TEXT,
        findings TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()

# Models for Request validation
class ReportSummaryModel(BaseModel):
    target_dir: str
    timestamp: str
    total_findings: int
    scanner_counts: dict

class GateResultModel(BaseModel):
    passed: bool
    status: str
    score: int
    reasons: list
    counts: dict

class FindingModel(BaseModel):
    scanner: str
    file: str
    line: int = None
    severity: str
    type: str
    description: str
    snippet: str = None

class UploadReportModel(BaseModel):
    summary: ReportSummaryModel
    result: GateResultModel
    findings: list[FindingModel]

# Set up templates directory
TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
os.makedirs(TEMPLATES_DIR, exist_ok=True)
templates = Jinja2Templates(directory=TEMPLATES_DIR)

@app.post("/api/reports")
def upload_report(report: UploadReportModel):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Serialize nested structures to JSON strings for SQLite storage
        reasons_str = json.dumps(report.result.reasons)
        counts_str = json.dumps(report.result.counts)
        scanner_counts_str = json.dumps(report.summary.scanner_counts)
        findings_list = [f.model_dump() for f in report.findings]
        findings_str = json.dumps(findings_list)
        
        cursor.execute("""
        INSERT INTO reports (timestamp, target_dir, total_findings, score, status, reasons, counts, scanner_counts, findings)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            report.summary.timestamp,
            report.summary.target_dir,
            report.summary.total_findings,
            report.result.score,
            report.result.status,
            reasons_str,
            counts_str,
            scanner_counts_str,
            findings_str
        ))
        
        report_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return {"status": "success", "id": report_id, "message": "Report uploaded successfully."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Database error: {e}")

@app.get("/api/reports")
def get_reports():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT id, timestamp, target_dir, total_findings, score, status FROM reports ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    
    return [dict(row) for row in rows]

@app.get("/api/reports/{report_id}")
def get_report_detail(report_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=404, detail="Report not found")
        
    report = dict(row)
    # Deserialize fields
    report["reasons"] = json.loads(report["reasons"])
    report["counts"] = json.loads(report["counts"])
    report["scanner_counts"] = json.loads(report["scanner_counts"])
    report["findings"] = json.loads(report["findings"])
    
    return report

@app.delete("/api/reports/{report_id}")
def delete_report(report_id: int):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM reports WHERE id = ?", (report_id,))
    conn.commit()
    conn.close()
    return {"status": "success", "message": f"Report {report_id} deleted."}

# Web views
@app.get("/", response_class=HTMLResponse)
def index_view(request: Request):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Load all scans for history
    cursor.execute("SELECT id, timestamp, target_dir, total_findings, score, status FROM reports ORDER BY id DESC")
    reports = [dict(row) for row in cursor.fetchall()]
    
    if not reports:
        conn.close()
        return templates.TemplateResponse("index.html", {
            "request": request,
            "reports": [],
            "latest_report": None,
            "stats": {
                "total_scans": 0,
                "avg_score": 0,
                "blocked_scans": 0,
                "allowed_scans": 0,
                "vulns_breakdown": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
            }
        })
        
    # Get latest report detail
    latest_id = reports[0]["id"]
    cursor.execute("SELECT * FROM reports WHERE id = ?", (latest_id,))
    latest_row = cursor.fetchone()
    conn.close()
    
    latest_report = dict(latest_row)
    latest_report["reasons"] = json.loads(latest_report["reasons"])
    latest_report["counts"] = json.loads(latest_report["counts"])
    latest_report["scanner_counts"] = json.loads(latest_report["scanner_counts"])
    latest_report["findings"] = json.loads(latest_report["findings"])
    
    # Calculate general statistics
    total_scans = len(reports)
    avg_score = int(sum(r["score"] for r in reports) / total_scans)
    blocked_scans = sum(1 for r in reports if r["status"] == "BLOCKED")
    allowed_scans = sum(1 for r in reports if r["status"] == "ALLOWED")
    
    # Cumulative vulnerabilities breakdown
    vulns_breakdown = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT counts FROM reports")
    for row in cursor.fetchall():
        counts = json.loads(row[0])
        for k, v in counts.items():
            k_cap = k.capitalize()
            if k_cap in vulns_breakdown:
                vulns_breakdown[k_cap] += v
    conn.close()
    
    stats = {
        "total_scans": total_scans,
        "avg_score": avg_score,
        "blocked_scans": blocked_scans,
        "allowed_scans": allowed_scans,
        "vulns_breakdown": vulns_breakdown
    }
    
    return templates.TemplateResponse("index.html", {
        "request": request,
        "reports": reports,
        "latest_report": latest_report,
        "stats": stats
    })

@app.get("/report/{report_id}", response_class=HTMLResponse)
def report_detail_view(request: Request, report_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Load all scans for history
    cursor.execute("SELECT id, timestamp, target_dir, total_findings, score, status FROM reports ORDER BY id DESC")
    reports = [dict(row) for row in cursor.fetchall()]
    
    cursor.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        return RedirectResponse(url="/")
        
    report = dict(row)
    report["reasons"] = json.loads(report["reasons"])
    report["counts"] = json.loads(report["counts"])
    report["scanner_counts"] = json.loads(report["scanner_counts"])
    report["findings"] = json.loads(report["findings"])
    
    # Calculate stats
    total_scans = len(reports)
    avg_score = int(sum(r["score"] for r in reports) / total_scans)
    blocked_scans = sum(1 for r in reports if r["status"] == "BLOCKED")
    allowed_scans = sum(1 for r in reports if r["status"] == "ALLOWED")
    
    vulns_breakdown = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT counts FROM reports")
    for r in cursor.fetchall():
        counts = json.loads(r[0])
        for k, v in counts.items():
            k_cap = k.capitalize()
            if k_cap in vulns_breakdown:
                vulns_breakdown[k_cap] += v
    conn.close()
    
    stats = {
        "total_scans": total_scans,
        "avg_score": avg_score,
        "blocked_scans": blocked_scans,
        "allowed_scans": allowed_scans,
        "vulns_breakdown": vulns_breakdown
    }
    
    return templates.TemplateResponse("index.html", {
        "request": request,
        "reports": reports,
        "latest_report": report,
        "stats": stats
    })

def start_server(host="127.0.0.1", port=8000):
    uvicorn.run(app, host=host, port=port)

if __name__ == "__main__":
    start_server()
