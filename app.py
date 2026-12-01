"""SentinelAI FastAPI application."""
import csv
import io
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Literal
from contextlib import asynccontextmanager
from urllib.parse import urlparse
from xml.sax.saxutils import escape

from dotenv import load_dotenv
load_dotenv()

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.encoders import jsonable_encoder
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer
import secrets

from config import settings
from database import store
from detections.engine import run_all, run_all_force
from incidents.service import correlate_alerts
from ai_engine.analyst import analyze_alert
from ai_engine.providers import analyze_incident
from intelligence import intel
from intelligence.intel import check_ip
from collectors.collector import SIM_MAP, parse_auth_log_text, parse_apache_access_log_text

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_REQUEST_BYTES = MAX_UPLOAD_BYTES + 64 * 1024
security = HTTPBasic(auto_error=False)
_rate_hits = {}
_rate_lock = threading.Lock()
_auth_failures = {}


class UploadBodyLimitMiddleware:
    """Bound streamed upload request bodies even when Content-Length is absent."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope.get("type") != "http" or scope.get("method") != "POST"
                or scope.get("path") not in {"/api/ingest/ssh", "/api/ingest/apache"}):
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length and content_length.isdigit() and int(content_length) > MAX_UPLOAD_REQUEST_BYTES:
            await self._reject(send)
            return

        chunks, total = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > MAX_UPLOAD_REQUEST_BYTES:
                await self._reject(send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        delivered = False

        async def replay():
            nonlocal delivered
            if delivered:
                return {"type": "http.disconnect"}
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(send):
        body = b'{"error":"Request exceeds upload size limit"}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def _auth_rate_limited(client_ip):
    now = time.time()
    with _rate_lock:
        failures = [stamp for stamp in _auth_failures.get(client_ip, []) if now - stamp < settings.rate_window]
        if len(failures) >= 10:
            _auth_failures[client_ip] = failures
            return True
        failures.append(now)
        _auth_failures[client_ip] = failures
        return False


def require_auth(request: Request, credentials: HTTPBasicCredentials | None = Depends(security)):
    if len(settings.auth_password) < 12:
        raise HTTPException(status_code=503, detail="Set SENTINEL_PASSWORD before using protected endpoints")
    if (credentials is None
            or not secrets.compare_digest(credentials.username, settings.auth_username)
            or not secrets.compare_digest(credentials.password, settings.auth_password)):
        ip = request.client.host if request.client else "unknown"
        if _auth_rate_limited(ip):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=401, detail="Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    with _rate_lock:
        _auth_failures.pop(request.client.host if request.client else "unknown", None)
    return credentials.username


def _check_rate(client_ip):
    now = time.time()
    with _rate_lock:
        hits = [stamp for stamp in _rate_hits.get(client_ip, []) if now - stamp < settings.rate_window]
        if len(hits) >= settings.rate_limit:
            _rate_hits[client_ip] = hits
            return False
        hits.append(now)
        _rate_hits[client_ip] = hits
        return True


def _ingest_alerts():
    alerts = run_all()
    incidents = correlate_alerts(alerts) if alerts else []
    if intel.VT_KEY or intel.ABUSE_KEY:
        for incident in incidents:
            intel_results = {}
            for ip in incident.get("entities", {}).get("ips", [])[:10]:
                intel_results[ip] = check_ip(ip)
            if intel_results:
                store.update_incident(incident["id"], actor="system", threat_intel=intel_results)
    return alerts


async def _read_log_payload(request: Request, file: UploadFile | None = None, text: str | None = None):
    if file is not None and file.filename:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Upload exceeds 5 MiB limit")
        if (file.filename != os.path.basename(file.filename)
            or "/" in file.filename or "\\" in file.filename):
            raise HTTPException(status_code=400, detail="Invalid upload filename")
        return data.decode("utf-8", errors="replace")
    if text is not None:
        return text
    content_type = request.headers.get("content-type", "")
    content_length = request.headers.get("content-length")
    if ("multipart/form-data" not in content_type and content_length
            and content_length.isdigit() and int(content_length) > MAX_UPLOAD_BYTES):
        raise HTTPException(status_code=413, detail="Request exceeds 5 MiB limit")
    if "application/json" in content_type:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="Invalid JSON request body")
        return body.get("text", "") if isinstance(body, dict) else ""
    if "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
        form = await request.form()
        upload = form.get("file")
        if hasattr(upload, "read") and getattr(upload, "filename", ""):
            return await _read_log_payload(request, file=upload)
        text = form.get("text", "")
        if isinstance(text, str) and len(text.encode("utf-8")) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Pasted log text exceeds 5 MiB limit")
        return text
    return (await request.body()).decode("utf-8", errors="replace")


def _persist_parsed_events(events, parser_type):
    inserted, duplicates = 0, 0
    for event in events:
        base = (event["source_ip"], event["event_type"], event["username"], event["status"], event["raw_log"])
        if parser_type == "ssh":
            log, created = store.add_log(*base, timestamp=event["timestamp"], hostname=event["hostname"],
                                         auth_method=event["auth_method"], event_action=event["event_action"], deduplicate=True)
        else:
            log, created = store.add_log(*base, timestamp=event["timestamp"], method=event["method"],
                                         path=event["path"], status_code=event["status_code"],
                                         user_agent=event["user_agent"], deduplicate=True)
        inserted += int(created)
        duplicates += int(not created)
    return inserted, duplicates


class LogIngest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_ip: IPvAnyAddress = "0.0.0.0"
    event_type: str = Field(default="unknown", max_length=80)
    username: str = Field(default="-", max_length=256)
    status: str = Field(default="unknown", max_length=32)
    raw_log: str = Field(default="", max_length=20000)


class SimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(default="brute_force", max_length=64)


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["New", "Open", "Investigating", "Resolved", "False Positive"] | None = None
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None
    false_positive_reason: str | None = Field(default=None, max_length=1000)

    @field_validator("false_positive_reason")
    @classmethod
    def trim_false_positive_reason(cls, value):
        if value is None:
            return value
        value = value.strip()
        if not value:
            raise ValueError("False-positive reason must not be blank")
        return value


class IncidentNote(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(min_length=1, max_length=4000)

    @field_validator("note")
    @classmethod
    def trim_note(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Note must not be blank")
        return value


@asynccontextmanager
async def lifespan(_app):
    store.get_stats()
    correlate_alerts(store.get_alerts(resolved=False, limit=1000))
    yield


app = FastAPI(title="SentinelAI", version="3.0.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(UploadBodyLimitMiddleware)
api = APIRouter(prefix="/api", dependencies=[Depends(require_auth)])


@app.exception_handler(StarletteHTTPException)
@app.exception_handler(HTTPException)
async def http_error_handler(_request, exc):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request, exc):
    return JSONResponse(status_code=422, content=jsonable_encoder({"error": "validation_error", "details": exc.errors()}))


@app.middleware("http")
async def security_headers_and_origin_check(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        if origin and urlparse(origin).netloc != request.headers.get("host", ""):
            return JSONResponse(status_code=403, content={"error": "Cross-origin request rejected"})
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    if request.url.path == "/docs":
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    else:
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    return response


@app.get("/openapi.json", dependencies=[Depends(require_auth)], include_in_schema=False)
def protected_openapi():
    return app.openapi()


@app.get("/docs", dependencies=[Depends(require_auth)], include_in_schema=False)
def protected_docs():
    from fastapi.openapi.docs import get_swagger_ui_html
    return get_swagger_ui_html(openapi_url="/openapi.json", title="SentinelAI API")


@api.get("/stats")
def stats():
    return store.get_stats()


@api.get("/logs")
def logs(limit: int = Query(default=100, ge=1, le=5000), event_type: str | None = None,
         search: str | None = Query(default=None, max_length=200)):
    return store.get_logs(limit=limit, event_type=event_type, search=search)


@api.get("/alerts")
def alerts(resolved: bool = False, severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None,
           limit: int = Query(default=100, ge=1, le=1000), search: str | None = Query(default=None, max_length=200)):
    return store.get_alerts(resolved=resolved, severity=severity, limit=limit, search=search)


@api.post("/alerts/{alert_id}/resolve")
def resolve(alert_id: int):
    store.resolve_alert(alert_id)
    return {"ok": True}


class BulkResolve(BaseModel):
    ids: list[int] = Field(default_factory=list, max_length=1000)


@api.post("/alerts/bulk-resolve")
def bulk_resolve(body: BulkResolve):
    return {"resolved": store.resolve_bulk(body.ids)}


@api.get("/alerts/{alert_id}/analyze")
def alert_analysis(alert_id: int):
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Not found")
    return analyze_alert(alert)


@api.post("/ingest")
def ingest(body: LogIngest, request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    log = store.add_log(str(body.source_ip), body.event_type, body.username, body.status, body.raw_log)
    alerts_created = _ingest_alerts()
    return {"id": log["id"], "alerts_created": len(alerts_created)}


@api.post("/ingest/ssh")
async def ingest_ssh(request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    source = await _read_log_payload(request)
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(status_code=400, detail="Provide pasted SSH log text or upload auth.log/secure")
    events, errors, ignored, lines_read = parse_auth_log_text(source)
    ingested, duplicates = _persist_parsed_events(events, "ssh")
    alerts_created = _ingest_alerts() if ingested else []
    return {"lines_read": lines_read, "ingested": ingested, "duplicates": duplicates,
            "ignored": ignored, "errors": errors, "alerts_created": len(alerts_created)}


@api.post("/ingest/apache")
async def ingest_apache(request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    source = await _read_log_payload(request)
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(status_code=400, detail="Provide pasted Apache access-log text or upload a file")
    events, errors, ignored, lines_read = parse_apache_access_log_text(source)
    ingested, duplicates = _persist_parsed_events(events, "apache")
    alerts_created = _ingest_alerts() if ingested else []
    return {"lines_read": lines_read, "ingested": ingested, "duplicates": duplicates,
            "ignored": ignored, "errors": errors, "alerts_created": len(alerts_created)}


@api.post("/simulate")
def simulate(body: SimulationRequest):
    scenario = SIM_MAP.get(body.type)
    if not scenario:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {body.type}")
    scenario()
    alerts_created = run_all_force(body.type)
    correlate_alerts(alerts_created)
    return {"type": body.type, "alerts_created": len(alerts_created)}


@api.get("/intel/all")
def intel_all():
    return store.get_intel_all()


@api.get("/intel/{ip}")
def intel_lookup(ip: str):
    return check_ip(ip)


@api.get("/incidents")
def incidents(status: Literal["New", "Open", "Investigating", "Resolved", "False Positive"] | None = None,
              limit: int = Query(default=200, ge=1, le=1000), search: str | None = Query(default=None, max_length=200)):
    return store.get_incidents(status=status, limit=limit, search=search)


@api.post("/demo/ingest")
def demo_ingest(request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    now = datetime.now(timezone.utc)
    ssh_stamp = now.strftime("%b %d %H:%M:%S")
    ssh_lines = [
        f"{ssh_stamp} demo-host sshd[{5100 + index}]: Failed password for admin from 198.51.100.44 port {41000 + index} ssh2"
        for index in range(5)
    ] + [
        f"{ssh_stamp} demo-host sshd[5200]: Accepted password for admin from 198.51.100.44 port 41006 ssh2",
        f"{ssh_stamp} demo-host sshd[5201]: Invalid user deploy from 203.0.113.72 port 41007",
        f"{ssh_stamp} demo-host sshd[5202]: Invalid user backup from 203.0.113.72 port 41008",
        f"{ssh_stamp} demo-host sshd[5203]: Invalid user service from 203.0.113.72 port 41009",
    ]
    apache_stamp = now.strftime("%d/%b/%Y:%H:%M:%S +0000")
    apache_lines = [
        f'203.0.113.90 - - [{apache_stamp}] "GET /search?q=1%20UNION%20SELECT%20password HTTP/1.1" 403 84 "-" "SentinelAI-Demo/1.0"',
        f'203.0.113.91 - - [{apache_stamp}] "GET /comment?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 84 "-" "SentinelAI-Demo/1.0"',
        f'203.0.113.92 - - [{apache_stamp}] "GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 404 84 "-" "SentinelAI-Demo/1.0"',
        f'203.0.113.93 - - [{apache_stamp}] "TRACE / HTTP/1.1" 405 84 "-" "SentinelAI-Demo/1.0"',
    ] + [
        f'203.0.113.94 - - [{apache_stamp}] "GET /demo-missing-{index} HTTP/1.1" 404 84 "-" "SentinelAI-Demo/1.0"'
        for index in range(12)
    ]
    before = {item["id"] for item in store.get_incidents(limit=1000)}
    ssh_events, ssh_errors, ssh_ignored, ssh_count = parse_auth_log_text("\n".join(ssh_lines))
    apache_events, apache_errors, apache_ignored, apache_count = parse_apache_access_log_text("\n".join(apache_lines))
    ssh_inserted, ssh_duplicates = _persist_parsed_events(ssh_events, "ssh")
    apache_inserted, apache_duplicates = _persist_parsed_events(apache_events, "apache")
    alerts_created = _ingest_alerts() if ssh_inserted or apache_inserted else []
    after = {item["id"] for item in store.get_incidents(limit=1000)}
    return {
        "ssh": {"lines_read": ssh_count, "ingested": ssh_inserted, "duplicates": ssh_duplicates, "errors": ssh_errors, "ignored": ssh_ignored},
        "apache": {"lines_read": apache_count, "ingested": apache_inserted, "duplicates": apache_duplicates, "errors": apache_errors, "ignored": apache_ignored},
        "alerts_created": len(alerts_created), "incidents_created": len(after - before),
    }


@api.get("/incidents/{incident_id}")
def incident_detail(incident_id: str):
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@api.patch("/incidents/{incident_id}")
def incident_update(incident_id: str, body: IncidentUpdate, user: str = Depends(require_auth)):
    changes = body.model_dump(exclude_unset=True)
    if changes.get("status") == "False Positive" and not changes.get("false_positive_reason"):
        raise HTTPException(status_code=422, detail="A reason is required for False Positive status")
    incident = store.update_incident(incident_id, actor=user, **changes)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@api.post("/incidents/{incident_id}/notes", status_code=201)
def incident_note(incident_id: str, body: IncidentNote, user: str = Depends(require_auth)):
    note = store.add_incident_note(incident_id, body.note, author=user)
    if not note:
        raise HTTPException(status_code=404, detail="Incident not found")
    return note


@api.post("/incidents/{incident_id}/analyze")
def incident_analyze(incident_id: str):
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    result = analyze_incident(incident)
    store.save_analysis(incident_id, result, provider=result.get("provider", "fallback"))
    return result


def _report_data(incident_id=None, status=None):
    if incident_id:
        item = store.get_incident(incident_id)
        if not item:
            raise HTTPException(status_code=404, detail="Incident not found")
        return [item]
    return [store.get_incident(item["id"]) for item in store.get_incidents(status=status, limit=1000)]


@api.get("/reports/{report_format}")
def report(report_format: Literal["json", "csv", "pdf"], incident_id: str | None = None,
           status: Literal["New", "Open", "Investigating", "Resolved", "False Positive"] | None = None):
    data = _report_data(incident_id, status)
    filename_id = re.sub(r"[^A-Za-z0-9_-]", "", incident_id or "all")[:60] or "all"
    if report_format == "json":
        content = json.dumps({"generated_at": store.now_ts(), "incidents": data}, indent=2, ensure_ascii=False)
        return Response(content, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="sentinel-{filename_id}.json"'})
    if report_format == "csv":
        output = io.StringIO()
        fields = ["id", "title", "status", "severity", "risk_score", "first_seen", "last_seen", "entities", "alerts", "threat_intel", "mitre", "analyses"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for item in data:
            row = {}
            for key in fields:
                value = json.dumps(item.get(key), ensure_ascii=False) if isinstance(item.get(key), (dict, list)) else item.get(key, "")
                if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                    value = "'" + value
                row[key] = value
            writer.writerow(row)
        return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="sentinel-{filename_id}.csv"'})
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = []
    for item in data:
        story.extend([
            Paragraph("SentinelAI Incident Report", styles["Title"]),
            Paragraph(f"<b>Incident:</b> {escape(item['id'])} — {escape(item['title'])}", styles["BodyText"]),
            Paragraph(f"<b>Status:</b> {escape(item['status'])} &nbsp; <b>Severity:</b> {escape(item['severity'])} &nbsp; <b>Deterministic risk:</b> {item['risk_score']}/100", styles["BodyText"]),
            Paragraph(f"<b>Time:</b> {escape(item['first_seen'])} to {escape(item['last_seen'])}", styles["BodyText"]),
            Paragraph(f"<b>Summary:</b> {escape(item.get('summary', ''))}", styles["BodyText"]),
            Paragraph(f"<b>Risk factors:</b> {escape(json.dumps(item.get('risk_factors', {}), ensure_ascii=False))}", styles["BodyText"]),
            Paragraph(f"<b>Entities:</b> {escape(json.dumps(item.get('entities', {}), ensure_ascii=False))}", styles["BodyText"]),
            Paragraph(f"<b>MITRE:</b> {escape(json.dumps(item.get('mitre', []), ensure_ascii=False))}", styles["BodyText"]),
            Paragraph(f"<b>Threat intelligence:</b> {escape(json.dumps(item.get('threat_intel', {}), ensure_ascii=False))}", styles["BodyText"]),
            Paragraph(f"<b>AI analysis:</b> {escape(json.dumps(item.get('analyses', []), ensure_ascii=False))}", styles["BodyText"]),
            Spacer(1, 10),
        ])
        for alert in item.get("alerts", []):
            story.append(Paragraph(f"<b>Alert {alert['id']}:</b> {escape(alert['severity'])} · {escape(alert['alert_type'])} · {escape(alert['timestamp'])}", styles["Heading3"]))
            story.append(Paragraph(escape(alert.get("description", "")), styles["BodyText"]))
            story.append(Paragraph("<b>Evidence:</b>", styles["BodyText"]))
            for evidence in alert.get("evidence", []):
                story.append(Preformatted(escape(evidence.get("raw_log", json.dumps(evidence, ensure_ascii=False))), styles["Code"], maxLineLength=100))
            story.append(Spacer(1, 6))
        story.append(Spacer(1, 18))
    SimpleDocTemplate(output, pagesize=letter, title="SentinelAI Incident Report").build(story)
    return Response(output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="sentinel-{filename_id}.pdf"'})


app.include_router(api)

assets_dir = os.path.join(os.path.dirname(__file__), "frontend", "dist", "assets")
if os.path.isdir(assets_dir):
    app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")


@app.get("/api/health")
def public_health():
    return {"status": "ok", "ts": store.now_ts()}


@app.get("/", include_in_schema=False)
def frontend():
    index_file = os.path.join(os.path.dirname(__file__), "frontend", "dist", "index.html")
    if os.path.isfile(index_file):
        return FileResponse(index_file)
    return JSONResponse({"message": "Frontend bundle is not built", "api": "/docs", "health": "/api/health"}, status_code=503)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host=settings.host, port=settings.port, reload=settings.debug)
