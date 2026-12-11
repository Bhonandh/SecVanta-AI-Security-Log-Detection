"""Bounded, asynchronous outbound incident webhook delivery."""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import queue
import socket
import sqlite3
import ssl
import threading
import time
from collections import OrderedDict, deque
from concurrent.futures import Future
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from database import store

logger = logging.getLogger(__name__)

MAX_PAYLOAD_BYTES = 8 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
CONNECT_TIMEOUT_SECONDS = 5
MAX_ATTEMPTS = 3
MAX_RETRY_DELAY_SECONDS = 30
MAX_DELIVERY_SECONDS = (
    MAX_ATTEMPTS * CONNECT_TIMEOUT_SECONDS
    + sum(min(2 ** index, MAX_RETRY_DELAY_SECONDS) for index in range(MAX_ATTEMPTS - 1))
    + 2
)
RATE_LIMIT = 10
RATE_WINDOW_SECONDS = 60
DEFAULT_QUEUE_SIZE = 100
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_WORKER_LOCK = threading.Lock()
_DNS_SLOTS = threading.BoundedSemaphore(8)
_ACTIVE_WORKER: WebhookWorker | None = None


class WebhookDeliveryError(Exception):
    """A safe, non-sensitive delivery failure."""

    def __init__(
        self,
        error_class: str,
        *,
        retriable: bool = True,
        status_code: int | None = None,
    ):
        self.error_class = error_class
        self.retriable = retriable
        self.status_code = status_code
        super().__init__(error_class)


@dataclass(frozen=True)
class WebhookConfig:
    url: str = field(default="", repr=False)
    min_severity: str = "HIGH"
    secret: str = field(default="", repr=False)
    format: str = "generic"
    public_url: str = field(default="", repr=False)

    def __post_init__(self):
        if self.url:
            if len(self.url) > 2048:
                raise ValueError("Webhook URL is too long")
            if any(ord(char) < 32 or ord(char) == 127 for char in self.url):
                raise ValueError("Webhook URL must be an absolute HTTPS URL without control characters")
            try:
                parsed = urlsplit(self.url)
                host = parsed.hostname
                port = parsed.port
                if port == 0:
                    raise ValueError("port must be nonzero")
            except ValueError as exc:
                raise ValueError("Webhook URL must be an absolute HTTPS URL") from exc
            if (
                parsed.scheme.lower() != "https"
                or not parsed.netloc
                or not host
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ValueError("Webhook URL must be an absolute HTTPS URL without credentials")
            try:
                host.encode("idna")
            except UnicodeError as exc:
                raise ValueError("Webhook URL host is invalid") from exc

        severity = str(self.min_severity).upper()
        if severity not in _SEVERITY_RANK:
            raise ValueError("Webhook minimum severity must be LOW, MEDIUM, HIGH, or CRITICAL")
        object.__setattr__(self, "min_severity", severity)

        webhook_format = str(self.format).lower()
        if webhook_format not in {"generic", "slack"}:
            raise ValueError("Webhook format must be generic or slack")
        object.__setattr__(self, "format", webhook_format)

        if self.public_url:
            if len(self.public_url) > 2048:
                raise ValueError("Public URL is too long")
            if any(ord(char) < 32 or ord(char) == 127 for char in self.public_url):
                raise ValueError("Public URL must not contain control characters")
            try:
                parsed_public = urlsplit(self.public_url)
                port = parsed_public.port
                if port == 0:
                    raise ValueError("port must be nonzero")
            except ValueError as exc:
                raise ValueError("Public URL must be an absolute HTTP(S) URL") from exc
            if (
                parsed_public.scheme.lower() not in {"http", "https"}
                or not parsed_public.netloc
                or not parsed_public.hostname
                or parsed_public.username is not None
                or parsed_public.password is not None
                or parsed_public.query
                or parsed_public.fragment
            ):
                raise ValueError("Public URL must be an absolute HTTP(S) URL without credentials, query, or fragment")

    @classmethod
    def from_env(cls):
        return cls(
            url=os.getenv("SECVANTA_WEBHOOK_URL", ""),
            min_severity=os.getenv("SECVANTA_WEBHOOK_MIN_SEVERITY", "HIGH"),
            secret=os.getenv("SECVANTA_WEBHOOK_SECRET", ""),
            format=os.getenv("SECVANTA_WEBHOOK_FORMAT", "generic"),
            public_url=os.getenv("SECVANTA_PUBLIC_URL", ""),
        )

    @property
    def configured(self):
        return bool(self.url)

    @property
    def host(self):
        return urlsplit(self.url).hostname if self.url else None


@dataclass(frozen=True)
class DeliveryOutcome:
    status: str
    http_status: int | None
    error_class: str | None
    attempt_count: int

    def as_dict(self):
        return {
            "status": self.status,
            "http_status": self.http_status,
            "error_class": self.error_class,
            "attempt_count": self.attempt_count,
        }


@dataclass
class _Job:
    incident: dict | None
    incident_id: str | None
    severity: str | None
    is_test: bool = False
    future: Future | None = None

    @property
    def dedupe_key(self):
        if self.is_test or self.incident_id is None or self.severity is None:
            return None
        return self.incident_id, self.severity


def severity_rank(value):
    return _SEVERITY_RANK.get(str(value or "").upper(), 0)


def notification_snapshot(incident):
    """Copy only approved incident data; never carry evidence or analyst text."""
    entities = incident.get("entities") or {}
    alerts = incident.get("alerts") or []
    entity_counts = incident.get("entity_counts")
    top_entities = incident.get("top_entities")
    if not isinstance(entity_counts, dict) or not isinstance(top_entities, dict):
        entity_counts = {}
        top_entities = {}
        for name in ("ips", "users", "hosts", "paths", "domains"):
            values = entities.get(name) or []
            if not isinstance(values, (list, tuple, set)):
                values = []
            entity_counts[name] = len(values)
            top_entities[name] = [
                _safe_text(value, 128)
                for value in _top_values(values)
                if value is not None
            ]

    source_mix = incident.get("detection_source_mix")
    confirmed_ids = incident.get("confirmed_mitre_ids")
    if not isinstance(source_mix, dict) or not isinstance(confirmed_ids, (list, tuple, set)):
        source_mix = {"rule": 0, "ml": 0}
        confirmed_ids = set()
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            source = alert.get("detection_source", "rule")
            if source in source_mix:
                source_mix[source] += 1
            mitre_id = alert.get("mitre_id")
            if source == "rule" and isinstance(mitre_id, str) and mitre_id:
                confirmed_ids.add(_safe_text(mitre_id, 32))

    return {
        "id": incident.get("id"),
        "title": incident.get("title"),
        "severity": incident.get("severity"),
        "risk_score": incident.get("risk_score"),
        "entity_counts": {
            name: max(0, int(entity_counts.get(name, 0) or 0))
            for name in ("ips", "users", "hosts", "paths", "domains")
        },
        "top_entities": {
            name: [
                _safe_text(value, 128)
                for value in _top_values(top_entities.get(name))
            ]
            for name in ("ips", "users", "hosts", "paths", "domains")
        },
        "detection_source_mix": {
            name: max(0, int(source_mix.get(name, 0) or 0))
            for name in ("rule", "ml")
        },
        "confirmed_mitre_ids": sorted({
            _safe_text(value, 32) for value in confirmed_ids if value
        })[:32],
        "first_seen": incident.get("first_seen"),
        "last_seen": incident.get("last_seen"),
    }


def signature_header(secret, timestamp, body):
    digest = hmac.new(
        secret.encode("utf-8"),
        str(timestamp).encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def _safe_text(value, limit=512):
    text = str(value or "")[:limit * 4]
    result = []
    for char in text:
        if char in "\t " or ord(char) >= 32 and ord(char) != 127:
            result.append(char)
            if len(result) == limit:
                break
    return "".join(result)


def _top_values(values):
    if isinstance(values, (list, tuple)):
        return values[:3]
    if isinstance(values, set):
        return sorted(values)[:3]
    return []


def _public_link(config, incident_id):
    if not config.public_url or not incident_id:
        return None
    parsed = urlsplit(config.public_url)
    base = urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc,
        parsed.path.rstrip("/"),
        "",
        "",
    ))
    return f"{base}/#live-incidents"


def _incident_payload(incident, config):
    entities = incident.get("entities") or {}
    entity_counts = {}
    top_entities = {}
    for name in ("ips", "users", "hosts", "paths", "domains"):
        if isinstance(incident.get("entity_counts"), dict):
            entity_counts[name] = max(0, int(incident["entity_counts"].get(name, 0) or 0))
        else:
            values = entities.get(name) or []
            if not isinstance(values, (list, tuple, set)):
                values = []
            safe_values = sorted({
                _safe_text(value, 128)
                for value in values
                if value is not None
            })
            entity_counts[name] = len(safe_values)
        if isinstance(incident.get("top_entities"), dict):
            source_values = incident["top_entities"].get(name) or []
            top_entities[name] = [
                _safe_text(value, 128) for value in _top_values(source_values)
            ]
        else:
            values = entities.get(name) or []
            if not isinstance(values, (list, tuple, set)):
                values = []
            top_entities[name] = sorted({
                _safe_text(value, 128) for value in values if value is not None
            })[:3]

    detection_source_mix = {"rule": 0, "ml": 0}
    confirmed_mitre_ids = set()
    if isinstance(incident.get("detection_source_mix"), dict):
        for source in detection_source_mix:
            detection_source_mix[source] = max(
                0, int(incident["detection_source_mix"].get(source, 0) or 0),
            )
        confirmed_mitre_ids = {
            _safe_text(value, 32)
            for value in incident.get("confirmed_mitre_ids", [])
            if value
        }
    else:
        for alert in incident.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            source = alert.get("detection_source", "rule")
            if source in detection_source_mix:
                detection_source_mix[source] += 1
            mitre_id = alert.get("mitre_id")
            if source == "rule" and isinstance(mitre_id, str) and mitre_id:
                confirmed_mitre_ids.add(_safe_text(mitre_id, 32))

    risk_score = incident.get("risk_score")
    if not isinstance(risk_score, (int, float)) or isinstance(risk_score, bool):
        risk_score = 0
    risk_score = max(0, min(100, int(risk_score)))
    incident_id = _safe_text(incident.get("id"), 128)
    return {
        "event": "secvanta.incident",
        "incident_id": incident_id,
        "title": _safe_text(incident.get("title"), 512),
        "severity": _safe_text(incident.get("severity"), 16).upper(),
        "risk_score": risk_score,
        "entity_counts": entity_counts,
        "top_entities": top_entities,
        "confirmed_mitre_ids": sorted(confirmed_mitre_ids)[:32],
        "detection_source_mix": detection_source_mix,
        "first_seen": _safe_text(incident.get("first_seen"), 64),
        "last_seen": _safe_text(incident.get("last_seen"), 64),
        "link": _public_link(config, incident_id),
    }


def _slack_text(fields):
    entity_counts = ", ".join(
        f"{name}={count}" for name, count in fields["entity_counts"].items()
    )
    top_entities = "; ".join(
        f"{name}: {', '.join(values) if values else 'none'}"
        for name, values in fields["top_entities"].items()
    )
    mitre = ", ".join(fields["confirmed_mitre_ids"]) or "none"
    sources = fields["detection_source_mix"]
    lines = [
        "SecVanta incident notification",
        f"Incident ID: {_slack_escape(fields['incident_id'])}",
        f"Title: {_slack_escape(fields['title'])}",
        f"Severity: {_slack_escape(fields['severity'])}",
        f"Risk score: {fields['risk_score']}",
        f"Entity counts: {_slack_escape(entity_counts)}",
        f"Top entities: {_slack_escape(top_entities)}",
        f"Confirmed MITRE IDs: {mitre}",
        f"Detection sources: rule={sources['rule']}, ml={sources['ml']}",
        f"First seen: {fields['first_seen']}",
        f"Last seen: {fields['last_seen']}",
    ]
    if fields["link"]:
        lines.append(f"Link: {_slack_escape(fields['link'])}")
    return "\n".join(lines)


def _slack_escape(value):
    return (
        str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace("*", "\\*").replace("_", "\\_").replace("~", "\\~").replace("`", "\\`")
    )


def build_payload(incident, config, *, test=False, timestamp=None):
    if test:
        if config.format == "slack":
            payload = {"text": "Test notification from SecVanta. This is not a real incident."}
        else:
            payload = {
                "event": "secvanta.webhook.test",
                "test": True,
                "message": "Test notification from SecVanta. This is not a real incident.",
                "sent_at": int(time.time() if timestamp is None else timestamp),
            }
    else:
        fields = _incident_payload(incident, config)
        if config.format == "slack":
            payload = {"text": _slack_text(fields)}
        else:
            payload = fields
    encoded = json.dumps(
        payload, ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise WebhookDeliveryError("PayloadTooLarge", retriable=False)
    return encoded


def _address_is_public(address):
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_reserved
        and not ip.is_multicast
        and not ip.is_unspecified
    )


def resolve_public_addresses(host, port, *, resolver=None, timeout=CONNECT_TIMEOUT_SECONDS):
    try:
        literal = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        address = str(literal)
        if not _address_is_public(address):
            raise WebhookDeliveryError("SSRFBlocked", retriable=False)
        if literal.version == 6:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", (address, port, 0, 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, port))]

    lookup = resolver or socket.getaddrinfo
    result_queue = queue.Queue(maxsize=1)
    if not _DNS_SLOTS.acquire(timeout=max(0.001, timeout)):
        raise WebhookDeliveryError("DNSResolutionBusy")

    def resolve():
        try:
            result_queue.put((True, lookup(host, port, type=socket.SOCK_STREAM)))
        except (OSError, ValueError, UnicodeError, OverflowError) as exc:
            result_queue.put((False, type(exc).__name__))
        finally:
            _DNS_SLOTS.release()

    try:
        threading.Thread(target=resolve, name="webhook-dns", daemon=True).start()
    except Exception:
        _DNS_SLOTS.release()
        raise
    try:
        succeeded, result = result_queue.get(timeout=max(0.001, timeout))
    except queue.Empty as exc:
        raise WebhookDeliveryError("DNSTimeout") from exc
    if not succeeded or not result:
        raise WebhookDeliveryError("DNSResolutionError")
    if any(not _address_is_public(info[4][0]) for info in result):
        raise WebhookDeliveryError("SSRFBlocked", retriable=False)
    return result


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, port, *, family, socktype, protocol, sockaddr, deadline, clock):
        super().__init__(
            host,
            port,
            timeout=max(0.001, deadline - clock()),
            context=ssl.create_default_context(),
        )
        self._family = family
        self._socktype = socktype
        self._protocol = protocol
        self._sockaddr = sockaddr
        self._deadline = deadline
        self._clock = clock

    def connect(self):
        remaining = self._deadline - self._clock()
        if remaining <= 0:
            raise TimeoutError
        raw_socket = socket.socket(self._family, self._socktype, self._protocol)
        try:
            raw_socket.settimeout(remaining)
            raw_socket.connect(self._sockaddr)
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
            remaining = self._deadline - self._clock()
            if remaining <= 0:
                raise TimeoutError
            self.sock.settimeout(remaining)
        except Exception:
            raw_socket.close()
            raise


def _open_pinned_connection(parsed, *, timeout=CONNECT_TIMEOUT_SECONDS, resolver=None, clock=time.monotonic):
    host = parsed.hostname
    port = parsed.port or 443
    deadline = clock() + timeout
    addresses = resolve_public_addresses(
        host, port, resolver=resolver, timeout=max(0.001, deadline - clock()),
    )
    family, socktype, protocol, _, sockaddr = addresses[0]
    return _PinnedHTTPSConnection(
        host,
        port,
        family=family,
        socktype=socktype,
        protocol=protocol,
        sockaddr=sockaddr,
        deadline=deadline,
        clock=clock,
    )


def send_once(config, body, *, timestamp, resolver=None, clock=time.monotonic):
    if not config.configured:
        raise WebhookDeliveryError("NotConfigured", retriable=False)
    parsed = urlsplit(config.url)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "SecVanta-Webhook/1.0",
    }
    if config.secret:
        headers["X-SecVanta-Signature"] = signature_header(
            config.secret, timestamp, body,
        )
    try:
        connection = _open_pinned_connection(
            parsed, timeout=CONNECT_TIMEOUT_SECONDS, resolver=resolver, clock=clock,
        )
    except WebhookDeliveryError:
        raise
    except Exception as exc:
        raise WebhookDeliveryError(type(exc).__name__) from exc
    try:
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        status_code = int(response.status)
        if 300 <= status_code < 400:
            raise WebhookDeliveryError(
                "RedirectRefused", retriable=False, status_code=status_code,
            )
        content_length = response.getheader("Content-Length")
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except (TypeError, ValueError) as exc:
                raise WebhookDeliveryError("InvalidResponseLength", status_code=status_code) from exc
            if declared_length < 0:
                raise WebhookDeliveryError("InvalidResponseLength", status_code=status_code)
            if declared_length > MAX_RESPONSE_BYTES:
                raise WebhookDeliveryError("ResponseTooLarge", status_code=status_code)
        content = response.read(MAX_RESPONSE_BYTES + 1)
        if len(content) > MAX_RESPONSE_BYTES:
            raise WebhookDeliveryError("ResponseTooLarge", status_code=status_code)
        if content_length is not None and len(content) != declared_length:
            raise WebhookDeliveryError("TruncatedResponse", status_code=status_code)
        if not 200 <= status_code < 300:
            raise WebhookDeliveryError(
                "HTTPStatusError", status_code=status_code,
            )
        return status_code
    except WebhookDeliveryError:
        raise
    except Exception as exc:
        raise WebhookDeliveryError(type(exc).__name__) from exc
    finally:
        connection.close()


class WebhookWorker:
    def __init__(
        self,
        config,
        *,
        sender=None,
        max_queue=DEFAULT_QUEUE_SIZE,
        clock=time.monotonic,
        sleep=None,
        rate_limit=RATE_LIMIT,
        rate_window=RATE_WINDOW_SECONDS,
    ):
        if max_queue < 1:
            raise ValueError("Webhook queue size must be positive")
        if rate_limit < 1 or rate_window < 1:
            raise ValueError("Webhook rate limit and window must be positive")
        self.config = config
        self.sender = sender
        self.max_queue = max_queue
        self.clock = clock
        self.sleep = sleep
        self.rate_limit = rate_limit
        self.rate_window = rate_window
        self._queue = deque()
        self._dropped_records = deque(maxlen=max_queue)
        self._pending_keys = set()
        self._recent_keys = OrderedDict()
        self._rate_times = deque()
        self._lock = threading.Condition()
        self._stop = threading.Event()
        self._thread = None
        self._dropped_count = 0
        self._dropped_logged = 0

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name="secvanta-webhook", daemon=True,
            )
            self._thread.start()

    def stop(self):
        self._stop.set()
        with self._lock:
            self._lock.notify_all()
            thread = self._thread
        if thread:
            thread.join(timeout=MAX_DELIVERY_SECONDS)
        with self._lock:
            pending = list(self._queue)
            self._queue.clear()
            drops = list(self._dropped_records)
            self._dropped_records.clear()
            self._pending_keys.clear()
        for job in pending:
            self._finish_job(
                job,
                DeliveryOutcome("failed", None, "WorkerShutdown", 0),
            )
        for job in drops:
            self._persist_dropped(job)

    def enqueue_incident(self, incident):
        if not self.config.configured:
            return False
        severity = str(incident.get("severity") or "").upper()
        if severity_rank(severity) < severity_rank(self.config.min_severity):
            return False
        incident_id = str(incident.get("id") or "")
        if not incident_id:
            return False
        snapshot = notification_snapshot(incident)
        return self._enqueue(_Job(snapshot, incident_id, severity))

    def enqueue_test(self):
        if not self.config.configured:
            raise WebhookDeliveryError("NotConfigured", retriable=False)
        future = Future()
        self._enqueue(_Job(None, None, None, is_test=True, future=future))
        return future

    def send_test(self, timeout=MAX_DELIVERY_SECONDS):
        return self.enqueue_test().result(timeout=timeout)

    def _enqueue(self, job):
        key = job.dedupe_key
        with self._lock:
            if key and (key in self._pending_keys or key in self._recent_keys):
                return False
            if len(self._queue) >= self.max_queue:
                dropped = self._queue.popleft()
                dropped_key = dropped.dedupe_key
                if dropped_key:
                    self._pending_keys.discard(dropped_key)
                self._dropped_count += 1
                if len(self._dropped_records) == self._dropped_records.maxlen:
                    forgotten = self._dropped_records.popleft()
                    if forgotten.future and not forgotten.future.done():
                        forgotten.future.set_result(
                            DeliveryOutcome("dropped", None, "QueueFull", 0),
                        )
                self._dropped_records.append(dropped)
                if dropped.future and not dropped.future.done():
                    dropped.future.set_result(
                        DeliveryOutcome("dropped", None, "QueueFull", 0),
                    )
            if key:
                self._pending_keys.add(key)
            self._queue.append(job)
            self._lock.notify()
        return True

    def _run(self):
        while not self._stop.is_set():
            if not self.run_once():
                with self._lock:
                    self._lock.wait(timeout=0.25)

    def run_once(self):
        with self._lock:
            if self._dropped_records:
                dropped = self._dropped_records.popleft()
                job = None
            elif self._queue:
                job = self._queue.popleft()
                dropped = None
                if job.dedupe_key:
                    self._pending_keys.discard(job.dedupe_key)
            else:
                return False
        if dropped is not None:
            self._persist_dropped(dropped)
            return True
        self._process_job(job)
        return True

    def _persist_dropped(self, job):
        try:
            store.increment_webhook_dropped_counter()
            self._dropped_logged += 1
        except (sqlite3.Error, OSError) as exc:
            logger.error("Webhook drop counter could not be persisted (%s)", type(exc).__name__)
            return
        try:
            store.create_webhook_delivery(
                job.incident_id,
                job.severity,
                is_test=job.is_test,
                status="dropped",
                error_class="QueueFull",
                attempt_count=0,
            )
        except (sqlite3.Error, OSError) as exc:
            logger.error("Webhook drop record could not be persisted (%s)", type(exc).__name__)

    def _process_job(self, job):
        try:
            delivery_id = store.create_webhook_delivery(
                job.incident_id, job.severity, is_test=job.is_test,
            )
        except (sqlite3.Error, OSError) as exc:
            logger.error("Webhook delivery record could not be created (%s)", type(exc).__name__)
            self._finish_job(
                job, DeliveryOutcome("failed", None, "StorageError", 0),
            )
            return
        if delivery_id is None:
            if job.dedupe_key:
                self._remember(job.dedupe_key)
            return
        try:
            body = build_payload(
                job.incident or {},
                self.config,
                test=job.is_test,
                timestamp=int(time.time()),
            )
        except WebhookDeliveryError as exc:
            outcome = DeliveryOutcome("failed", exc.status_code, exc.error_class, 0)
        else:
            try:
                outcome = self._deliver(body)
            except Exception as exc:  # noqa: BLE001 - isolate unexpected sender failures in the worker.
                error_class = type(exc).__name__
                logger.error("Webhook delivery worker failed (%s)", error_class)
                outcome = DeliveryOutcome("failed", None, error_class, 0)
        try:
            store.update_webhook_delivery(
                delivery_id,
                status=outcome.status,
                status_code=outcome.http_status,
                error_class=outcome.error_class,
                attempt_count=outcome.attempt_count,
            )
        except (sqlite3.Error, OSError) as exc:
            logger.error("Webhook delivery result could not be persisted (%s)", type(exc).__name__)
        if job.dedupe_key:
            self._remember(job.dedupe_key)
        self._finish_job(job, outcome)

    def _remember(self, key):
        with self._lock:
            self._recent_keys[key] = None
            self._recent_keys.move_to_end(key)
            while len(self._recent_keys) > 4096:
                self._recent_keys.popitem(last=False)

    def _rate_slot(self):
        while not self._stop.is_set():
            now = self.clock()
            while self._rate_times and now - self._rate_times[0] >= self.rate_window:
                self._rate_times.popleft()
            if len(self._rate_times) < self.rate_limit:
                self._rate_times.append(now)
                return True
            delay = max(0.0, self.rate_window - (now - self._rate_times[0]))
            if self.sleep is not None:
                self.sleep(delay)
            elif self._stop.wait(delay):
                return False
        return False

    def _send(self, body, timestamp):
        if self.sender:
            return self.sender(self.config, body, timestamp)
        return send_once(self.config, body, timestamp=timestamp, clock=self.clock)

    def _deliver(self, body):
        error_class = "DeliveryFailed"
        status_code = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            if not self._rate_slot():
                return DeliveryOutcome("failed", None, "WorkerShutdown", attempt - 1)
            try:
                status_code = self._send(body, int(time.time()))
                return DeliveryOutcome("sent", status_code, None, attempt)
            except WebhookDeliveryError as exc:
                error_class = exc.error_class
                status_code = exc.status_code
                if not exc.retriable or attempt == MAX_ATTEMPTS:
                    break
            except (OSError, TimeoutError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
                error_class = type(exc).__name__
                logger.error("Webhook delivery failed (%s)", error_class)
                if attempt == MAX_ATTEMPTS:
                    break
            if self._stop.is_set():
                return DeliveryOutcome("failed", status_code, "WorkerShutdown", attempt)
            delay = min(2 ** (attempt - 1), MAX_RETRY_DELAY_SECONDS)
            if self.sleep is not None:
                self.sleep(delay)
            elif self._stop.wait(delay):
                return DeliveryOutcome("failed", status_code, "WorkerShutdown", attempt)
        logger.warning("Webhook delivery failed (%s)", error_class)
        return DeliveryOutcome("failed", status_code, error_class, attempt)

    def _finish_job(self, job, outcome):
        if job.future and not job.future.done():
            job.future.set_result(outcome)

    def status(self):
        persisted = store.get_webhook_delivery_status()
        counters = persisted["counters"]
        counters["dropped"] += max(0, self._dropped_count - self._dropped_logged)
        with self._lock:
            counters["queued"] = len(self._queue)
        return {
            "configured": self.config.configured,
            "host": self.config.host if self.config.configured else None,
            "last_delivery": persisted["last_delivery"],
            "counters": counters,
        }


def set_active_worker(worker):
    global _ACTIVE_WORKER
    with _WORKER_LOCK:
        _ACTIVE_WORKER = worker


def enqueue_notifications(incidents):
    with _WORKER_LOCK:
        worker = _ACTIVE_WORKER
    if worker is None:
        return 0
    queued = 0
    for incident in incidents:
        try:
            queued += int(worker.enqueue_incident(incident))
        except Exception as exc:  # noqa: BLE001 - notifications must not fail the ingestion request.
            logger.error("Webhook notification could not be queued (%s)", type(exc).__name__)
    return queued
