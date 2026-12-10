"""Durable, rate-limited automatic triage for live incidents."""
import hashlib
import json
import logging
import sqlite3
import threading
import time
from concurrent.futures import Future

from ai_engine.providers import DEFAULT_TIMEOUT, analyze_incident, select_provider
from detections.prompt_injection import extra_patterns
from database import store

DEBOUNCE_SECONDS = 2
MAX_PER_MINUTE = 6
MAX_QUEUE = 1000
MAX_CACHE = 1000
logger = logging.getLogger(__name__)


def state_hash(incident):
    material = [incident["id"], incident["risk_score"],
                sorted(alert["id"] for alert in incident.get("alerts", [])),
                sorted((alert["id"], alert["severity"], json.dumps(alert.get("evidence", []), sort_keys=True))
                       for alert in incident.get("alerts", [])
                       if alert.get("alert_type") == "ai_prompt_injection")]
    return hashlib.sha256(json.dumps(material, separators=(",", ":")).encode()).hexdigest()


def enqueue(incident_id, *, now=None, debounce=DEBOUNCE_SECONDS, max_queue=MAX_QUEUE):
    """Queue a material live-incident change without calling a provider."""
    now = time.time() if now is None else now
    with store._db() as conn:
        config = conn.execute("SELECT ai_auto FROM live_configuration WHERE singleton=1").fetchone()
        if not config or not config["ai_auto"]:
            return "disabled"
        incident = store.get_incident(incident_id)
        if not incident:
            raise ValueError("Cannot queue a missing incident")
        digest = state_hash(incident)
        existing = conn.execute(
            "SELECT state_hash FROM ai_triage_jobs WHERE incident_id=?", (incident_id,)
        ).fetchone()
        if existing and existing["state_hash"] == digest:
            return "unchanged"
        if not existing and conn.execute("SELECT COUNT(*) FROM ai_triage_jobs").fetchone()[0] >= max_queue:
            store.add_live_ingestion_event(
                "auto-triage", "ai_queue_full",
                "Automatic triage queue is full; this incident was not queued.",
            )
            logger.warning("Automatic triage queue is full; incident was not queued")
            return "full"
        conn.execute(
            """INSERT INTO ai_triage_jobs(incident_id,state_hash,scheduled_at) VALUES(?,?,?)
               ON CONFLICT(incident_id) DO UPDATE SET state_hash=excluded.state_hash,
               scheduled_at=excluded.scheduled_at,revision=ai_triage_jobs.revision+1""",
            (incident_id, digest, now + debounce),
        )
        return "queued"


def _cache_key(digest, provider):
    identity = [digest, provider.name, provider.model, bool(provider.api_key), "prompt-hardening-v1", extra_patterns()]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()


class TriageWorker:
    """One bounded worker; all provider requests run outside ingestion locks."""

    def __init__(self, *, clock=None, max_per_minute=MAX_PER_MINUTE, debounce=DEBOUNCE_SECONDS):
        if max_per_minute < 1 or debounce < 0:
            raise ValueError("triage rate must be positive and debounce non-negative")
        self.clock = clock or time.time
        self.max_per_minute = max_per_minute
        self.debounce = debounce
        self._stop = threading.Event()
        self._thread = None
        self.last_error = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="auto-triage", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(DEFAULT_TIMEOUT + 2)
            if self._thread.is_alive():
                logger.error("Automatic triage worker did not stop within the provider timeout")

    def _run(self):
        while not self._stop.is_set():
            try:
                self.run_once()
                self.last_error = None
            except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:
                self.last_error = type(exc).__name__
                logger.error("Automatic triage worker failed (%s)", self.last_error)
            self._stop.wait(0.25)

    def run_once(self):
        """Process at most one ready job; returns whether work was completed."""
        now = self.clock()
        with store._db() as conn:
            ready = conn.execute(
                """SELECT 1 FROM live_configuration
                   WHERE singleton=1 AND ai_auto=1 AND EXISTS
                   (SELECT 1 FROM ai_triage_jobs WHERE scheduled_at<=?)""", (now,)
            ).fetchone()
        if not ready:
            return False
        with store.atomic():
            with store._db() as conn:
                config = conn.execute("SELECT ai_auto FROM live_configuration WHERE singleton=1").fetchone()
                if not config or not config["ai_auto"]:
                    return False
                job = conn.execute(
                    """SELECT * FROM ai_triage_jobs WHERE scheduled_at<=?
                       ORDER BY scheduled_at,incident_id LIMIT 1""", (now,)
                ).fetchone()
                if not job:
                    return False
                job = dict(job)
                incident = store.get_incident(job["incident_id"])
                if not incident:
                    conn.execute("DELETE FROM ai_triage_jobs WHERE incident_id=?", (job["incident_id"],))
                    return True
                digest = state_hash(incident)
                if digest != job["state_hash"]:
                    conn.execute(
                        """UPDATE ai_triage_jobs SET state_hash=?,scheduled_at=?,revision=revision+1
                           WHERE incident_id=?""", (digest, now + self.debounce, job["incident_id"])
                    )
                    return False
                provider = select_provider()
                cache_key = _cache_key(digest, provider)
                cached = conn.execute(
                    "SELECT result_json FROM ai_triage_cache WHERE cache_key=?", (cache_key,)
                ).fetchone()
                if cached:
                    self._save_and_remove(conn, job, json.loads(cached["result_json"]), cache_key)
                    return True
                conn.execute("DELETE FROM ai_triage_attempts WHERE attempted_at<=?", (now - 60,))
                attempts = conn.execute("SELECT COUNT(*) FROM ai_triage_attempts").fetchone()[0]
                if attempts >= self.max_per_minute:
                    return False
                conn.execute("INSERT INTO ai_triage_attempts(attempted_at) VALUES(?)", (now,))

        future = Future()
        started = threading.Event()

        def call_provider():
            started.set()
            try:
                future.set_result(analyze_incident(incident, provider))
            except BaseException as exc:
                future.set_exception(exc)

        with store.ai_provider_start_lock:
            if not store.get_live_configuration()["ai_auto"] or self._stop.is_set():
                return False
            threading.Thread(target=call_provider, name="triage-provider", daemon=True).start()
            started.wait()
        result = future.result()
        with store.atomic():
            with store._db() as conn:
                current = conn.execute("SELECT * FROM ai_triage_jobs WHERE incident_id=?",
                                       (job["incident_id"],)).fetchone()
                enabled = conn.execute("SELECT ai_auto FROM live_configuration WHERE singleton=1").fetchone()
                latest = store.get_incident(job["incident_id"])
                if (not enabled or not enabled["ai_auto"] or not current or not latest
                        or current["revision"] != job["revision"] or state_hash(latest) != digest):
                    return False
                self._save_and_remove(conn, job, result, cache_key)
                if result["provider"] != "fallback":
                    conn.execute(
                        """INSERT INTO ai_triage_cache(cache_key,result_json,created_at) VALUES(?,?,?)
                           ON CONFLICT(cache_key) DO UPDATE SET result_json=excluded.result_json,
                           created_at=excluded.created_at""", (cache_key, json.dumps(result), now)
                    )
                    conn.execute(
                        """DELETE FROM ai_triage_cache WHERE cache_key IN
                           (SELECT cache_key FROM ai_triage_cache ORDER BY created_at DESC,cache_key
                            LIMIT -1 OFFSET ?)""", (MAX_CACHE,)
                    )
        return True

    @staticmethod
    def _save_and_remove(conn, job, result, cache_key):
        previous = conn.execute(
            """SELECT state_hash,result_json FROM ai_analyses WHERE incident_id=?
               ORDER BY id DESC LIMIT 1""",
            (job["incident_id"],),
        ).fetchone()
        if (not previous or previous["state_hash"] != cache_key
                or json.loads(previous["result_json"]) != result):
            store.save_analysis(job["incident_id"], result, provider=result["provider"], state_hash=cache_key)
        conn.execute(
            "DELETE FROM ai_triage_jobs WHERE incident_id=? AND revision=?",
            (job["incident_id"], job["revision"]),
        )
