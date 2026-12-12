"""SecVanta FastAPI application."""
import asyncio
import csv
import ipaddress
import io
import json
import logging
import os
import re
import sqlite3
import sys
import threading
import time
from contextvars import ContextVar
from bisect import bisect_right
from datetime import datetime, timezone
from typing import Literal
from contextlib import asynccontextmanager
from functools import partial
from urllib.parse import urlsplit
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
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer
import secrets

from config import get_env, settings
from database import store
from detections.engine import run_all
from incidents.service import correlate_alerts
from ai_engine.analyst import analyze_alert
from ai_engine.providers import analyze_incident, select_provider, DEFAULT_TIMEOUT
from ai_engine.triage import TriageWorker, enqueue as enqueue_triage, DEBOUNCE_SECONDS, MAX_PER_MINUTE, MAX_QUEUE
from intelligence import intel
from intelligence.intel import check_ip
from collectors.collector import SIM_MAP, parse_auth_log_text, parse_apache_access_log_text
from collectors.structured import parse_structured_log_text
from collectors.mixed import parse_mixed_log_text, StructuredFormats
from live.service import LiveManager
from live.anomaly import drain as drain_live_anomalies, rule_windows, status as ml_status, seed_baseline
from notifications.webhook import (
    WebhookConfig,
    WebhookDeliveryError,
    WebhookWorker,
    enqueue_notifications,
    set_active_worker,
    severity_rank,
)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_REQUEST_BODY_BYTES = 6 * 1024 * 1024
MAX_SQLITE_INTEGER = 2**63 - 1
security = HTTPBasic(auto_error=False)
_rate_hits = {}
_rate_lock = threading.Lock()
_manual_rate_hits = {}
_MANUAL_ANALYSIS_RATE_LIMIT = int(get_env("MANUAL_ANALYSIS_RATE_LIMIT", "10"))
_MANUAL_ANALYSIS_RATE_WINDOW = int(get_env("MANUAL_ANALYSIS_RATE_WINDOW", "60"))
_MANUAL_ANALYSIS_MAX_CLIENTS = 4096
if _MANUAL_ANALYSIS_RATE_LIMIT < 1 or _MANUAL_ANALYSIS_RATE_WINDOW < 1:
    raise ValueError("Manual analysis rate limit and window must be positive integers")
_ingest_lock = threading.RLock()
_auth_failures = {}
_AUTH_LOCKOUT_SECONDS = 60
_AUTH_FAILURE_MAX_KEYS = 4096
logger = logging.getLogger(__name__)
RETENTION_INTERVAL_SECONDS = 24 * 60 * 60
_notification_events_context = ContextVar("notification_events", default=None)


class RequestBodyLimitMiddleware:
    """Bound all streamed HTTP request bodies, including bodies without a length."""

    def __init__(self, app, max_bytes=None):
        self.app = app
        if max_bytes is None:
            raw_limit = get_env("MAX_REQUEST_BODY_BYTES", str(DEFAULT_MAX_REQUEST_BODY_BYTES))
            try:
                max_bytes = int(raw_limit)
            except ValueError as exc:
                raise ValueError("SECVANTA_MAX_REQUEST_BODY_BYTES must be an integer") from exc
        if max_bytes < 1:
            raise ValueError("SECVANTA_MAX_REQUEST_BODY_BYTES must be positive")
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")
        if content_length and content_length.isdigit():
            if int(content_length) > self.max_bytes:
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
            if total > self.max_bytes:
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
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(send):
        body = b'{"error":"Request body exceeds size limit"}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def _prune_auth_failures(now):
    for key, (failures, blocked_until) in list(_auth_failures.items()):
        recent = [stamp for stamp in failures if now - stamp < settings.rate_window]
        if (blocked_until and blocked_until <= now) or not recent:
            _auth_failures.pop(key, None)
        else:
            _auth_failures[key] = (recent, blocked_until)
    if len(_auth_failures) > _AUTH_FAILURE_MAX_KEYS:
        oldest = sorted(
            _auth_failures,
            key=lambda key: max(
                _auth_failures[key][1],
                max(_auth_failures[key][0], default=0),
            ),
        )
        for key in oldest[:len(_auth_failures) - _AUTH_FAILURE_MAX_KEYS]:
            _auth_failures.pop(key, None)


def _auth_rate_limited(key):
    now = time.time()
    with _rate_lock:
        _prune_auth_failures(now)
        failures, blocked_until = _auth_failures.get(key, ([], 0))
        if blocked_until > now:
            return True
        failures = [stamp for stamp in failures if now - stamp < settings.rate_window]
        failures.append(now)
        _auth_failures[key] = (
            failures, now + _AUTH_LOCKOUT_SECONDS if len(failures) >= 10 else 0,
        )
        _prune_auth_failures(now)
        return len(failures) >= 10


def require_auth(request: Request, credentials: HTTPBasicCredentials | None = Depends(security)):
    local_development_password = (
        settings.environment == "development" and settings.auth_password == "admin"
    )
    if len(settings.auth_password) < 12 and not local_development_password:
        raise HTTPException(
            status_code=503,
            detail="Set SECVANTA_PASSWORD to at least 12 characters; admin is local-development only",
        )
    ip = request.client.host if request.client else "unknown"
    username = credentials.username if credentials else ""
    username_key = ("user", ip, username)
    ip_key = ("ip", ip)
    with _rate_lock:
        now = time.time()
        _prune_auth_failures(now)
        if any(_auth_failures.get(key, ([], 0))[1] > now for key in (username_key, ip_key)):
            raise HTTPException(status_code=429, detail="Too many authentication failures")
    if (credentials is None
            or not secrets.compare_digest(credentials.username, settings.auth_username)
            or not secrets.compare_digest(credentials.password, settings.auth_password)):
        username_limited = _auth_rate_limited(username_key)
        ip_limited = _auth_rate_limited(ip_key)
        if username_limited or ip_limited:
            raise HTTPException(status_code=429, detail="Too many authentication failures")
        raise HTTPException(status_code=401, detail="Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    with _rate_lock:
        _auth_failures.pop(username_key, None)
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


def _check_manual_analysis_rate(client_ip):
    now = time.time()
    with _rate_lock:
        for key, hits in list(_manual_rate_hits.items()):
            fresh_hits = [stamp for stamp in hits if now - stamp < _MANUAL_ANALYSIS_RATE_WINDOW]
            if fresh_hits:
                _manual_rate_hits[key] = fresh_hits
            else:
                _manual_rate_hits.pop(key, None)

        hits = _manual_rate_hits.get(client_ip, [])
        if len(hits) >= _MANUAL_ANALYSIS_RATE_LIMIT:
            wait = max(1, int(_MANUAL_ANALYSIS_RATE_WINDOW - (now - hits[0]) + 0.999))
            raise HTTPException(
                status_code=429,
                detail="Manual analysis rate limit exceeded",
                headers={"Retry-After": str(wait)},
            )
        if client_ip not in _manual_rate_hits and len(_manual_rate_hits) >= _MANUAL_ANALYSIS_MAX_CLIENTS:
            oldest_client = min(
                _manual_rate_hits,
                key=lambda key: _manual_rate_hits[key][-1],
            )
            _manual_rate_hits.pop(oldest_client, None)
            hits = []
        hits.append(now)
        _manual_rate_hits[client_ip] = hits


def _enrich_incidents(incidents):
    if intel.VT_KEY or intel.ABUSE_KEY:
        for incident in incidents:
            intel_results = {}
            for ip in incident.get("entities", {}).get("ips", [])[:10]:
                intel_results[ip] = check_ip(ip)
            if intel_results:
                with store.atomic():
                    current = store.get_incident(incident["id"], include_details=False)
                    if current:
                        merged = {**current["threat_intel"], **intel_results}
                        store.update_incident(incident["id"], actor="system", threat_intel=merged)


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


class BatchRename(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)

    @field_validator("name")
    @classmethod
    def trim_name(cls, value):
        if not value.strip():
            raise ValueError("Name must not be blank")
        return value.strip()


class LiveFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=1024)
    source: Literal["ssh", "apache", "auto"]


class LiveConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    files: list[LiveFile] | None = Field(default=None, max_length=32)
    ai_auto: bool | None = None


class DemoBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_ip: IPvAnyAddress
    source: Literal["ssh_login", "apache_access"]


_ANALYSIS_PARSERS = {
    "ssh": parse_auth_log_text,
    "apache": parse_apache_access_log_text,
    **{source: partial(parse_structured_log_text, source=source)
       for source in ("edr", "dns", "dhcp", "sqlserver", "postgresql")},
}


_SOURCE_IDS = {
    "ssh": "ssh", "apache": "apache", "edr": "edr", "dns": "dns",
    "dhcp": "dhcp", "sqlserver": "sqlserver", "postgresql": "postgresql",
}


def _parse_single_source(text, source_type):
    parser = _ANALYSIS_PARSERS[source_type]
    source_id = _SOURCE_IDS[source_type]
    events, errors, ignored = [], [], 0
    formats = StructuredFormats()
    line_results = []
    lines = text.splitlines()
    counts = {source_id: {"lines": 0, "parsed": 0, "ingested": 0,
                           "duplicates": 0, "ignored": 0, "errors": 0}}
    for line_number, raw_line in enumerate(lines, 1):
        counts[source_id]["lines"] += 1
        if not raw_line.strip():
            ignored += 1
            counts[source_id]["ignored"] += 1
            line_results.append({"line_number": line_number, "source": source_id,
                                 "status": "ignored", "raw_line": raw_line})
            continue
        converted = formats.parse(raw_line, source_id) if source_id in {
            "edr", "dns", "dhcp", "sqlserver", "postgresql"
        } else None
        if converted and converted[3] == "csv_header":
            ignored += 1
            counts[source_id]["ignored"] += 1
            line_results.append({"line_number": line_number, "source": source_id,
                                 "status": "ignored", "raw_line": raw_line, "format": "csv_header"})
            continue
        if converted:
            _, parsed, parse_errors, format_name = converted
            source_ignored = 0
        else:
            parsed, parse_errors, source_ignored, _ = parser(raw_line)
            format_name = "syslog" if source_id == "ssh" else "apache" if source_id == "apache" else "json"
        if parsed:
            event = parsed[0]
            event["_analysis_line_number"] = line_number
            event["_analysis_source"] = source_id
            events.append(event)
            counts[source_id]["parsed"] += 1
            line_results.append({"line_number": line_number, "source": source_id,
                                 "status": "parsed", "raw_line": raw_line, "format": format_name})
        elif parse_errors:
            for item in parse_errors:
                errors.append({"line": line_number, "source": source_id, "message": item["message"]})
            counts[source_id]["errors"] += 1
            line_results.append({"line_number": line_number, "source": source_id,
                                 "status": "error", "raw_line": raw_line,
                                 "error": parse_errors[0]["message"], "format": format_name})
        else:
            ignored += source_ignored
            counts[source_id]["ignored"] += 1
            line_results.append({"line_number": line_number, "source": source_id,
                                 "status": "ignored", "raw_line": raw_line, "format": format_name})
    return events, errors, ignored, len(lines), line_results, counts


def _process_analysis(source, source_type, name):
    if source_type == "mixed":
        events, errors, ignored, lines_read, line_results, counts = parse_mixed_log_text(source)
    else:
        events, errors, ignored, lines_read, line_results, counts = _parse_single_source(source, source_type)
    return _process_analysis_events(
        events, source_type, name, lines_read, errors, ignored,
        input_text=source, line_results=line_results, source_counts=counts,
    )


def _detect_batch(batch_id, timestamps, new_event_ids=None, rule_alerts=None,
                  notification_events=None, extra_ioc_ips=None):
    correlated = {}
    if notification_events is None:
        notification_events = _notification_events_context.get()
    if not timestamps:
        return correlated
    new_times = sorted(store._timestamp_epoch(value) for value in timestamps)
    window_seconds = 60 * max(
        10, settings.ssh_brute_force_window, settings.ssh_password_spray_window,
        settings.ssh_invalid_user_window, settings.ssh_success_failure_window,
        settings.ssh_multi_activity_window, settings.apache_sensitive_path_window,
        settings.apache_signature_window, settings.apache_activity_window,
        settings.structured_detection_window,
    )
    end = datetime.fromtimestamp(new_times[-1] + window_seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    anchors = store.get_event_timestamps(min(timestamps), end)
    for timestamp in anchors:
        epoch = store._timestamp_epoch(timestamp)
        nearest = bisect_right(new_times, epoch) - 1
        if nearest < 0 or new_times[nearest] < epoch - window_seconds:
            continue
        with store.analysis_window(batch_id, timestamp, new_event_ids):
            alerts = run_all(strict=True, extra_ioc_ips=extra_ioc_ips) if extra_ioc_ips else run_all(strict=True)
            for alert in alerts:
                if rule_alerts is not None:
                    rule_alerts.append(alert)
                existing_ids = {item["id"] for item in store.get_incidents(limit=1000)}
                incidents = correlate_alerts(
                    [alert], notification_events=notification_events,
                )
                correlated.update({incident["id"]: incident for incident in incidents})
                relation = "existing" if incidents and incidents[0]["id"] in existing_ids else "new"
                store.link_analysis_alert(batch_id, alert["id"], relation)
                if rule_alerts is not None:
                    for incident in incidents:
                        enqueue_triage(incident["id"])
    store.snapshot_analysis_incidents(batch_id, only_missing=new_event_ids is not None)
    return correlated


def _process_analysis_events(events, source_type, name, lines_read, errors, ignored, deduplicate=True,
                             input_text="", line_results=None, source_counts=None, live_checkpoint=None):
    line_results = line_results or []
    source_counts = source_counts or {}
    notification_events = []
    with _ingest_lock, store.atomic():
        if live_checkpoint is None:
            batch_id = store.create_analysis_batch(
                source_type, name, lines_read, 0, 0, ignored, errors,
                input_text=input_text, source_counts=source_counts,
            )
        else:
            batch = store.live_batch()
            batch_id, start_line = batch["id"], batch["lines_read"]
            for item in line_results:
                item["line_number"] += start_line
            for event in events:
                event["_analysis_line_number"] += start_line
            for error in errors:
                error["line"] += start_line
        line_by_number = {item["line_number"]: item for item in line_results}
        ingested = duplicates = 0
        timestamps = set()
        new_event_ids = set()
        new_events = []
        for event in events:
            line_number = event.get("_analysis_line_number")
            source_id = event.get("_analysis_source", source_type)
            log_result = store.add_log(
                event["source_ip"], event["event_type"], event["username"], event["status"],
                event["raw_log"], timestamp=event.get("timestamp"),
                hostname=event.get("hostname", ""), auth_method=event.get("auth_method", ""),
                event_action=event.get("event_action", ""), method=event.get("method", ""),
                path=event.get("path", ""), status_code=event.get("status_code"),
                user_agent=event.get("user_agent", ""), deduplicate=deduplicate,
                structured_data_json=event.get("structured_data_json", ""),
            )
            log, created = log_result if deduplicate else (log_result, True)
            store.link_analysis_event(batch_id, log["id"], created, line_number, source_id)
            if line_number in line_by_number:
                line_by_number[line_number]["log_id"] = log["id"]
                line_by_number[line_number]["status"] = "ingested" if created else "duplicate"
            source_counts.setdefault(source_id, {"lines": 0, "parsed": 0, "ingested": 0,
                                                  "duplicates": 0, "ignored": 0, "errors": 0})
            source_counts[source_id]["ingested"] += int(created)
            source_counts[source_id]["duplicates"] += int(not created)
            ingested += int(created)
            duplicates += int(not created)
            if created:
                timestamps.add(log["timestamp"])
                new_event_ids.add(log["id"])
                new_events.append(log)
        if live_checkpoint is None:
            store.finish_analysis_batch(batch_id, ingested, duplicates)
            store.save_analysis_lines(batch_id, line_results, source_counts)
            token = _notification_events_context.set(notification_events)
            try:
                correlated = _detect_batch(batch_id, timestamps)
            finally:
                _notification_events_context.reset(token)
            batch = store.get_analysis_batch(batch_id)
        else:
            store.append_live_batch(batch_id, lines_read, ingested, duplicates, ignored, errors, source_counts)
            store.save_analysis_lines(batch_id, line_results, None)
            store.save_live_checkpoint(**live_checkpoint, batch_id=batch_id, start_line=start_line, count=lines_read)
            rule_alerts = []
            token = _notification_events_context.set(notification_events)
            try:
                correlated = _detect_batch(
                    batch_id, timestamps, new_event_ids, rule_alerts,
                )
            finally:
                _notification_events_context.reset(token)
            store.enqueue_live_ml(batch_id, new_events, rule_windows(rule_alerts),
                                  live_checkpoint["display_path"])
            batch = {"id": batch_id, "lines_read": lines_read, "ingested": ingested,
                     "duplicates": duplicates, "errors": errors}
    enqueue_notifications(notification_events)
    _enrich_incidents(correlated.values())
    if live_checkpoint is not None:
        drain_live_anomalies()
    return batch


def _process_ingestion(source, parser_type):
    batch = _process_analysis(source, parser_type, f"{parser_type.upper()} analysis")
    result = {key: batch[key] for key in
            ("lines_read", "ingested", "duplicates", "ignored", "errors", "alerts_created")}
    result["batch_id"] = batch["id"]
    return result


@asynccontextmanager
async def lifespan(_app):
    notification_config = WebhookConfig.from_env()
    _warn_multiple_workers()
    store.get_stats()
    retention_days = store.retention_days()
    retention_task = None
    retention_stop = None
    retention_thread_stop = None
    _app.state.retention_task = None
    if retention_days:
        await asyncio.to_thread(store.run_retention, retention_days)
        retention_stop = asyncio.Event()
        retention_thread_stop = threading.Event()
        retention_task = asyncio.create_task(
            _retention_loop(retention_days, retention_stop, retention_thread_stop),
        )
        _app.state.retention_task = retention_task
    correlate_alerts(store.get_alerts(resolved=False, limit=1000))
    manager = LiveManager()
    worker = TriageWorker()
    notification_worker = WebhookWorker(notification_config)
    _app.state.live = manager
    _app.state.triage = worker
    _app.state.webhook_worker = notification_worker
    set_active_worker(notification_worker)
    worker.start()
    notification_worker.start()
    try:
        await manager.restore()
        yield
    finally:
        try:
            if retention_task:
                retention_thread_stop.set()
                retention_stop.set()
                await retention_task
        finally:
            try:
                await manager.stop(persist=False)
            finally:
                try:
                    await run_in_threadpool(worker.stop)
                finally:
                    try:
                        await run_in_threadpool(notification_worker.stop)
                    finally:
                        set_active_worker(None)


async def _retention_loop(days, stop_event, thread_stop):
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(
                stop_event.wait(), timeout=RETENTION_INTERVAL_SECONDS,
            )
        except asyncio.TimeoutError:
            try:
                await asyncio.to_thread(
                    store.run_retention, days, stop_event=thread_stop,
                )
            except (OSError, sqlite3.Error):
                logger.exception("Scheduled database retention failed; it will retry in 24 hours")


def _warn_multiple_workers():
    values = [os.getenv("WEB_CONCURRENCY", "")]
    for index, arg in enumerate(sys.argv):
        if arg.startswith("--workers="):
            values.append(arg.split("=", 1)[1])
        elif arg == "--workers" and index + 1 < len(sys.argv):
            values.append(sys.argv[index + 1])
    if any(value.strip().isdigit() and int(value.strip()) > 1 for value in values):
        logger.warning("Multiple server workers are configured; live ingestion and ML require exactly one worker")


app = FastAPI(title="SecVanta", version="3.0.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(RequestBodyLimitMiddleware)
api = APIRouter(prefix="/api", dependencies=[Depends(require_auth)])


def _origin_tuple(value, scheme=None, host_only=False):
    try:
        parsed = urlsplit(f"//{value}" if host_only else value)
        effective_scheme = (scheme or parsed.scheme).lower()
        if (effective_scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
            return None
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if effective_scheme == "https" else 80
    return effective_scheme, parsed.hostname.lower(), port


@app.exception_handler(StarletteHTTPException)
@app.exception_handler(HTTPException)
async def http_error_handler(_request, exc):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail}, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request, exc):
    def omit_inputs(value):
        if isinstance(value, dict):
            return {key: omit_inputs(item) for key, item in value.items() if key != "input"}
        if isinstance(value, list):
            return [omit_inputs(item) for item in value]
        return value

    return JSONResponse(status_code=422, content=jsonable_encoder({
        "error": "validation_error", "details": omit_inputs(exc.errors()),
    }))


@app.middleware("http")
async def security_headers_and_origin_check(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin")
        allowed_origins = {
            parsed
            for value in get_env("ALLOWED_ORIGINS").split(",")
            if value.strip() and (parsed := _origin_tuple(value.strip())) is not None
        }
        if origin:
            trusted_proxy = get_env("TRUSTED_PROXY").strip().lower() in {"1", "true", "yes", "on"}
            scheme = request.url.scheme
            forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
            if trusted_proxy and forwarded_proto in {"http", "https"}:
                scheme = forwarded_proto
            request_origin = _origin_tuple(origin)
            host_origin = _origin_tuple(
                request.headers.get("host", ""), scheme=scheme, host_only=True,
            )
            if request_origin is None or (
                request_origin not in allowed_origins and request_origin != host_origin
            ):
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
    return get_swagger_ui_html(openapi_url="/openapi.json", title="SecVanta API")


@api.get("/stats")
def stats():
    return store.get_stats()


@api.get("/dashboard/records")
def dashboard_records(
    kind: Literal["events", "findings", "critical", "incidents"],
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=MAX_SQLITE_INTEGER),
    search: str | None = Query(default=None, max_length=200),
    source: Literal["ssh_login", "apache_access", "edr", "dns", "dhcp", "sqlserver_audit", "postgresql_audit"] | None = None,
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None,
    status: Literal["New", "Open", "Investigating", "success", "failed", "unknown"] | None = None,
):
    return store.get_dashboard_records(
        kind, limit=limit, offset=offset, search=search, source=source,
        severity=severity, status=status,
    )


@api.get("/dashboard/event-counts")
def dashboard_event_counts():
    return store.get_event_source_counts()


@api.get("/analysis")
def analysis_history(limit: int = Query(default=100, ge=1, le=500),
                     offset: int = Query(default=0, ge=0, le=MAX_SQLITE_INTEGER)):
    return store.list_analysis_batches(limit=limit, offset=offset)


@api.put("/live/config")
async def live_config(body: LiveConfig, request: Request):
    try:
        files = [item.model_dump() for item in body.files] if body.files is not None else None
        await request.app.state.live.configure(files, ai_auto=body.ai_auto)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    config = await run_in_threadpool(store.get_live_configuration)
    return {"files": config["files"], "ai_auto": config["ai_auto"]}


def _include_notification_status(status, request):
    status["notifications"] = request.app.state.webhook_worker.status()
    return status


@api.post("/live/start")
async def live_start(request: Request):
    try:
        await request.app.state.live.start()
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _include_notification_status(
        await request.app.state.live.status(), request,
    )


@api.post("/live/stop")
async def live_stop(request: Request):
    await request.app.state.live.stop()
    return _include_notification_status(
        await request.app.state.live.status(), request,
    )


@api.get("/live/status")
async def live_status(request: Request):
    try:
        return _include_notification_status(
            await request.app.state.live.status(), request,
        )
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@api.post("/notifications/test")
async def notifications_test(request: Request):
    _check_manual_analysis_rate(request.client.host if request.client else "unknown")
    worker = request.app.state.webhook_worker
    try:
        outcome = await run_in_threadpool(worker.send_test)
    except WebhookDeliveryError as exc:
        if exc.error_class == "NotConfigured":
            raise HTTPException(status_code=503, detail="Webhook notifications are not configured") from exc
        raise HTTPException(status_code=502, detail="Webhook test delivery could not be queued") from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Webhook test delivery timed out") from exc
    return outcome.as_dict()


@api.get("/live/feed")
def live_feed(since: int = Query(default=0, ge=0, le=MAX_SQLITE_INTEGER)):
    items = store.get_live_feed(since)
    updates = store.get_live_prompt_injection_updates(since) if since else []
    return {"items": items, "next_id": items[-1]["id"] if items else since, "updated_alerts": updates}


@api.get("/live/incidents")
def live_incidents(limit: int = Query(default=200, ge=1, le=1000)):
    return store.get_live_incidents(limit)


@api.get("/live/entities")
def live_entities(minutes: int = Query(default=5, ge=1)):
    if minutes not in (5, 15, 60):
        raise HTTPException(status_code=422, detail="minutes must be 5, 15, or 60")
    return store.get_live_entities(minutes)


@api.get("/live/series")
def live_series(minutes: int = Query(default=60, ge=1)):
    if minutes != 60:
        raise HTTPException(status_code=422, detail="minutes must be 60")
    return store.get_live_series()


def _demo_mode_enabled():
    return get_env("DEMO_MODE").strip().lower() in {"1", "true", "yes", "on"}


def _require_demo_mode():
    if not _demo_mode_enabled():
        raise HTTPException(status_code=403, detail="Demo mode is disabled")


@api.get("/live/ml/status")
def live_ml_status():
    return {**ml_status(), "demo_mode": _demo_mode_enabled()}


@api.get("/live/anomalies")
def live_anomalies(since: int = Query(default=0, ge=0, le=MAX_SQLITE_INTEGER)):
    items = store.get_live_anomalies(since)
    return {"items": items, "next_id": items[-1]["id"] if items else since}


@api.get("/live/ai/status")
def live_ai_status(request: Request):
    provider = select_provider()
    return {
        **store.get_live_ai_stats(),
        "provider": provider.name, "model": provider.model, "configured": bool(provider.api_key),
        "ai_auto": store.get_live_configuration()["ai_auto"],
        "last_error": request.app.state.triage.last_error,
        "debounce_seconds": DEBOUNCE_SECONDS, "max_per_minute": MAX_PER_MINUTE,
        "max_queue": MAX_QUEUE, "socket_timeout_seconds": DEFAULT_TIMEOUT,
    }


@api.post("/live/ml/seed-baseline", dependencies=[Depends(_require_demo_mode)])
def live_seed_baseline(body: DemoBaseline):
    try:
        seed_baseline(str(body.source_ip), body.source)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ml_status()


@api.post("/analysis", status_code=201)
async def create_analysis(request: Request, source: Literal["ssh", "apache", "edr", "dns", "dhcp", "sqlserver", "postgresql", "mixed"]):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    text = await _read_log_payload(request)
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(status_code=400, detail="Provide log text or upload a file")
    name = f"{source.upper()} analysis"
    if "multipart/form-data" in request.headers.get("content-type", ""):
        form = await request.form()
        upload = form.get("file")
        filename = getattr(upload, "filename", "")
        supplied_name = form.get("name")
        if isinstance(supplied_name, str) and supplied_name.strip():
            name = supplied_name.strip()
        elif filename:
            name = filename
    elif "application/json" in request.headers.get("content-type", ""):
        body = await request.json()
        if isinstance(body, dict) and isinstance(body.get("name"), str) and body["name"].strip():
            name = body["name"].strip()
    if len(name) > 200:
        raise HTTPException(status_code=422, detail="Analysis name must be at most 200 characters")
    return await run_in_threadpool(_process_analysis, text, source, name)


@api.get("/analysis/{batch_id}")
def analysis_detail(batch_id: str):
    batch = store.get_analysis_batch(batch_id)
    if not batch:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return batch


@api.patch("/analysis/{batch_id}")
def analysis_rename(batch_id: str, body: BatchRename):
    if not store.rename_analysis_batch(batch_id, body.name):
        raise HTTPException(status_code=404, detail="Analysis not found")
    return store.get_analysis_batch(batch_id)


@api.delete("/analysis/{batch_id}")
def analysis_delete(batch_id: str):
    if not store.delete_analysis_batch(batch_id):
        raise HTTPException(status_code=404, detail="Analysis not found")
    return {"ok": True}


def _analysis_csv(batch):
    output = io.StringIO()
    fields = ("record_type", "batch_id", "created_at", "line_number", "source", "format", "status",
              "raw_line", "finding_id", "alert_type", "detection_source", "severity", "confidence",
              "description", "mitre_id", "incident_id", "evidence")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()

    def safe(value):
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        value = str(value or "")
        return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value

    for line in batch.get("line_results", []):
        writer.writerow({
            "record_type": "input_line", "batch_id": batch["id"], "created_at": batch["created_at"],
            "line_number": line["line_number"], "source": line.get("source") or "unclassified",
            "format": line.get("format", ""), "status": line["status"], "raw_line": safe(line.get("raw_line")),
        })
    for alert in batch.get("alerts", []):
        writer.writerow({
            "record_type": "finding", "batch_id": batch["id"], "created_at": batch["created_at"],
            "finding_id": alert["id"], "alert_type": alert["alert_type"],
            "detection_source": alert.get("detection_source", "rule"),
            "severity": alert["severity"], "confidence": alert["confidence"],
            "description": safe(alert["description"]), "mitre_id": alert["mitre_id"],
            "incident_id": alert.get("incident_id"),
            "evidence": safe(alert.get("evidence", []) if alert.get("detection_source") == "ml"
                             else [item.get("raw_log", "") for item in alert.get("evidence", [])]),
        })
    for error in batch.get("errors", []):
        writer.writerow({
            "record_type": "error", "batch_id": batch["id"], "created_at": batch["created_at"],
            "line_number": error.get("line"), "source": error.get("source") or "",
            "status": "error", "description": safe(error.get("message")),
        })
    return output.getvalue()


def _analysis_pdf(batch):
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [
        Paragraph("SecVanta Analysis Report", styles["Title"]),
        Paragraph(f"<b>Report:</b> {escape(batch['name'])}", styles["Heading2"]),
        Paragraph(f"<b>Batch ID:</b> {escape(batch['id'])}", styles["BodyText"]),
        Paragraph(f"<b>Source:</b> {escape(batch['source'])} &nbsp; <b>Submitted:</b> {escape(batch['created_at'])} UTC", styles["BodyText"]),
        Paragraph(
            f"<b>Lines:</b> {batch['lines_read']} &nbsp; <b>Ingested:</b> {batch['ingested']} &nbsp; "
            f"<b>Duplicates:</b> {batch['duplicates']} &nbsp; <b>Ignored:</b> {batch['ignored']} &nbsp; "
            f"<b>Errors:</b> {len(batch['errors'])} &nbsp; <b>Findings:</b> {batch['alerts_created']}",
            styles["BodyText"],
        ),
        Paragraph(f"<b>Source breakdown:</b> {escape(json.dumps(batch.get('source_counts', {}), ensure_ascii=False))}", styles["BodyText"]),
        Spacer(1, 10),
        Paragraph("Original Input", styles["Heading2"]),
    ]
    for line in batch.get("line_results", []):
        source = line.get("source") or "Unclassified"
        format_name = line.get("format") or "format unavailable"
        story.append(Paragraph(f"Line {line['line_number']} — {escape(source)} · {escape(format_name)} · {escape(line['status'])}", styles["Heading4"]))
        story.append(Preformatted(line.get("raw_line", ""), styles["Code"], maxLineLength=100))
    story.append(Paragraph("Findings and Incidents", styles["Heading2"]))
    if not batch.get("alerts"):
        story.append(Paragraph("No new findings were generated for this submission.", styles["BodyText"]))
    for alert in batch.get("alerts", []):
        incident_id = alert.get("incident_id") or "No linked incident"
        story.extend([
            Paragraph(
                f"{escape(alert['severity'])} · {escape(alert['alert_type'])} · "
                f"{escape(alert['timestamp'])} · Incident {escape(str(incident_id))}",
                styles["Heading3"],
            ),
            Paragraph(escape(alert.get("description", "")), styles["BodyText"]),
            Paragraph(
                f"<b>Source IP:</b> {escape(alert.get('source_ip', ''))} &nbsp; "
                f"<b>Confidence:</b> {escape(alert.get('confidence', ''))} &nbsp; "
                f"<b>MITRE:</b> {escape(alert.get('mitre_id', ''))} {escape(alert.get('mitre_technique', ''))} "
                f"· {escape(alert.get('tactic', ''))}",
                styles["BodyText"],
            ),
        ])
        for evidence in alert.get("evidence", []):
            line_label = f"Line {evidence['line_number']} · " if evidence.get("line_number") else ""
            story.append(Paragraph(
                f"Evidence · {escape(line_label)}"
                f"{escape(str(evidence.get('source') or evidence.get('event_type', '')))} · "
                f"{escape(str(evidence.get('event_id', '')))} · "
                f"{escape(str(evidence.get('source_batch_id', '')))} · "
                f"{escape(str(evidence.get('timestamp', '')))}",
                styles["BodyText"],
            ))
            evidence_text = (
                json.dumps(evidence, ensure_ascii=False) if alert.get("detection_source") == "ml"
                else evidence.get("raw_log", "")
            )
            story.append(Preformatted(evidence_text, styles["Code"], maxLineLength=100))
        story.append(Spacer(1, 6))
    story.append(Paragraph("Parsing Errors", styles["Heading2"]))
    if batch.get("errors"):
        for error in batch["errors"]:
            story.append(Paragraph(
                f"Line {error.get('line', '—')} · {escape(error.get('source') or 'Unknown source')}: "
                f"{escape(error.get('message', ''))}",
                styles["BodyText"],
            ))
    else:
        story.append(Paragraph("No parsing errors.", styles["BodyText"]))
    SimpleDocTemplate(output, pagesize=letter, title="SecVanta Analysis Report").build(story)
    return output.getvalue()


@api.get("/analysis/{batch_id}/export/{report_format}")
def analysis_export(batch_id: str, report_format: Literal["json", "csv", "pdf"]):
    batch = store.get_analysis_batch(batch_id)
    if not batch:
        raise HTTPException(status_code=404, detail="Analysis not found")
    filename_id = re.sub(r"[^A-Za-z0-9_-]", "", batch_id)[:60] or "analysis"
    if report_format == "json":
        content = json.dumps(batch, indent=2, ensure_ascii=False)
        media_type = "application/json"
    elif report_format == "csv":
        content = _analysis_csv(batch)
        media_type = "text/csv"
    else:
        content = _analysis_pdf(batch)
        media_type = "application/pdf"
    return Response(
        content, media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="secvanta-analysis-{filename_id}.{report_format}"'},
    )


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
def alert_analysis(alert_id: int, request: Request):
    alert = store.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Not found")
    _check_manual_analysis_rate(request.client.host if request.client else "unknown")
    result = analyze_alert(alert)
    saved = store.save_analysis(alert.get("incident_id"), result, provider=result["provider"], alert_id=alert_id)
    return {**result, "saved": True, "analysis_id": saved["id"]}


@api.post("/ingest")
def ingest(body: LogIngest, request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    event = body.model_dump()
    event["source_ip"] = str(body.source_ip)
    batch = _process_analysis_events([event], "generic", "Generic ingestion", 1, [], 0, deduplicate=False)
    return {"id": batch["events"][0]["id"], "alerts_created": batch["alerts_created"], "batch_id": batch["id"]}


@api.post("/ingest/ssh")
async def ingest_ssh(request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    source = await _read_log_payload(request)
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(status_code=400, detail="Provide pasted SSH log text or upload auth.log/secure")
    return await run_in_threadpool(_process_ingestion, source, "ssh")


@api.post("/ingest/apache")
async def ingest_apache(request: Request):
    if not _check_rate(request.client.host if request.client else "unknown"):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    source = await _read_log_payload(request)
    if not isinstance(source, str) or not source.strip():
        raise HTTPException(status_code=400, detail="Provide pasted Apache access-log text or upload a file")
    return await run_in_threadpool(_process_ingestion, source, "apache")


@api.post("/simulate")
def simulate(body: SimulationRequest):
    scenario = SIM_MAP.get(body.type)
    if not scenario:
        raise HTTPException(status_code=400, detail=f"Unknown attack type: {body.type}")
    attack_alert_types = {
        "brute_force": {"brute_force"},
        "port_scan": {"port_scan"},
        "malware": {"malware_ioc"},
        "sql_injection": {"sql_injection"},
        "xss": {"xss_attempt"},
        "privilege_escalation": {"privilege_escalation"},
        "lateral_movement": {"lateral_movement"},
        "data_exfiltration": {"data_exfiltration"},
    }
    requested_types = (
        set().union(*attack_alert_types.values())
        if body.type == "mixed" else attack_alert_types[body.type]
    )
    with _ingest_lock, store.atomic():
        latest = store.get_logs(limit=1)
        last_log_id = latest[0]["id"] if latest else 0
        scenario()
        logs = store.get_logs_after(last_log_id)
        batch_id = store.create_analysis_batch("simulation", f"{body.type} simulation", len(logs), 0, 0, 0, [])
        for log in logs:
            store.link_analysis_event(batch_id, log["id"], True)
        store.finish_analysis_batch(batch_id, len(logs), 0)
        demo_ioc_ips = {log["source_ip"] for log in logs if log.get("raw_log", "").startswith("[SIM] C2 beacon")}
        correlated = _detect_batch(batch_id, {log["timestamp"] for log in logs}, extra_ioc_ips=demo_ioc_ips)
        batch = store.get_analysis_batch(batch_id)
    _enrich_incidents(correlated.values())
    simulated_ips = {log["source_ip"] for log in logs}
    alerts_created = [alert for alert in batch["alerts"]
                      if alert["alert_type"] in requested_types
                      and simulated_ips.intersection(alert.get("affected_ips", []))]
    return {"type": body.type, "alerts_created": len(alerts_created), "batch_id": batch_id}


@api.get("/intel/all")
def intel_all():
    return store.get_intel_all()


@api.get("/intel/{ip}")
def intel_lookup(ip: str, request: Request):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        address = None
    if address is not None and address.is_global:
        _check_manual_analysis_rate(request.client.host if request.client else "unknown")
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
        f'203.0.113.90 - - [{apache_stamp}] "GET /search?q=1%20UNION%20SELECT%20password HTTP/1.1" 403 84 "-" "SecVanta-Demo/1.0"',
        f'203.0.113.91 - - [{apache_stamp}] "GET /comment?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 84 "-" "SecVanta-Demo/1.0"',
        f'203.0.113.92 - - [{apache_stamp}] "GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1" 404 84 "-" "SecVanta-Demo/1.0"',
        f'203.0.113.93 - - [{apache_stamp}] "TRACE / HTTP/1.1" 405 84 "-" "SecVanta-Demo/1.0"',
    ] + [
        f'203.0.113.94 - - [{apache_stamp}] "GET /demo-missing-{index} HTTP/1.1" 404 84 "-" "SecVanta-Demo/1.0"'
        for index in range(12)
    ]
    before = {item["id"] for item in store.get_incidents(limit=1000)}
    ssh_events, ssh_errors, ssh_ignored, ssh_count = parse_auth_log_text("\n".join(ssh_lines))
    apache_events, apache_errors, apache_ignored, apache_count = parse_apache_access_log_text("\n".join(apache_lines))
    batch = _process_analysis_events(
        ssh_events + apache_events, "demo", "Demo ingestion", ssh_count + apache_count,
        ssh_errors + apache_errors, ssh_ignored + apache_ignored,
    )
    ssh_inserted = sum(event["batch_inserted"] for event in batch["events"] if event["event_type"] == "ssh_login")
    apache_inserted = sum(event["batch_inserted"] for event in batch["events"] if event["event_type"] == "apache_access")
    ssh_duplicates = len(ssh_events) - ssh_inserted
    apache_duplicates = len(apache_events) - apache_inserted
    after = {item["id"] for item in store.get_incidents(limit=1000)}
    return {
        "ssh": {"lines_read": ssh_count, "ingested": ssh_inserted, "duplicates": ssh_duplicates, "errors": ssh_errors, "ignored": ssh_ignored},
        "apache": {"lines_read": apache_count, "ingested": apache_inserted, "duplicates": apache_duplicates, "errors": apache_errors, "ignored": apache_ignored},
        "alerts_created": batch["alerts_created"], "incidents_created": len(after - before), "batch_id": batch["id"],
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
    previous = store.get_incident(incident_id)
    if not previous:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident = store.update_incident(incident_id, actor=user, **changes)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    if severity_rank(incident.get("severity")) > severity_rank(previous.get("severity")):
        enqueue_notifications([incident])
    return incident


@api.post("/incidents/{incident_id}/notes", status_code=201)
def incident_note(incident_id: str, body: IncidentNote, user: str = Depends(require_auth)):
    note = store.add_incident_note(incident_id, body.note, author=user)
    if not note:
        raise HTTPException(status_code=404, detail="Incident not found")
    return note


@api.post("/incidents/{incident_id}/analyze")
def incident_analyze(incident_id: str, request: Request):
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    _check_manual_analysis_rate(request.client.host if request.client else "unknown")
    result = analyze_incident(incident)
    store.save_analysis(incident_id, result, provider=result.get("provider", "fallback"))
    return result


def _report_data(incident_id=None, status=None, scope=None):
    if incident_id:
        item = store.get_incident(incident_id)
        if not item:
            raise HTTPException(status_code=404, detail="Incident not found")
        return [item]
    if scope == "live":
        incidents = store.get_live_incidents(limit=1000)
        if status:
            incidents = [item for item in incidents if item["status"] == status]
        return [store.get_incident(item["id"]) for item in incidents]
    return [store.get_incident(item["id"]) for item in store.get_incidents(status=status, limit=1000)]


@api.get("/reports/{report_format}")
def report(report_format: Literal["json", "csv", "pdf"], incident_id: str | None = None,
           status: Literal["New", "Open", "Investigating", "Resolved", "False Positive"] | None = None,
           scope: Literal["live"] | None = None):
    data = _report_data(incident_id, status, scope)
    filename_id = re.sub(r"[^A-Za-z0-9_-]", "", incident_id or ("live-session" if scope == "live" else "all"))[:60] or "all"
    if report_format == "json":
        content = json.dumps({"generated_at": store.now_ts(), "incidents": data}, indent=2, ensure_ascii=False)
        return Response(content, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="secvanta-{filename_id}.json"'})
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
        return Response(output.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="secvanta-{filename_id}.csv"'})
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = []
    for item in data:
        story.extend([
            Paragraph("SecVanta Incident Report", styles["Title"]),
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
    SimpleDocTemplate(output, pagesize=letter, title="SecVanta Incident Report").build(story)
    return Response(output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="secvanta-{filename_id}.pdf"'})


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
