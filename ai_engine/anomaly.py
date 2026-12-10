"""Standalone event-time anomaly detection for SSH and Apache events.

Call ``process`` outside the ingestion lock, with each event supplied only once.
By default, rule windows must arrive before their buckets close, and late
events are rejected. Live callers can instead retract rule-tainted baselines
and explicitly record late events without scoring them.
Feature explanations compare each bucket with the entity's historical medians;
they are not IsolationForest feature attributions. The score combines a robust
deviation with the forest decision, when available: 6 or higher is anomalous,
and the forest can trigger at a robust deviation of at least 3. A zero MAD
uses a scale of max(1, 10% of the median). Alerted buckets are not learned.
Pending events are retained in SQLite, not in an in-memory queue. Install
``requirements-ml.txt`` to enable the optional forest.
"""
import json
import re
from datetime import datetime, timezone
from statistics import median
from threading import RLock

from database import store

_SOURCES = {"ssh_login", "apache_access"}
ALERT_THRESHOLD = 6
_process_lock = RLock()
_APACHE_BYTES = re.compile(r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[^"]*"\s+\d{3}\s+(\d+|-)(?:\s|$)')
_FEATURES = (
    "event_count", "failed_ratio", "distinct_users", "distinct_paths",
    "distinct_domains", "client_error_ratio", "server_error_ratio", "bytes",
    "hour", "new_path",
)
_LABELS = {
    "event_count": "event count", "failed_ratio": "failed ratio",
    "distinct_users": "distinct users", "distinct_paths": "distinct paths",
    "distinct_domains": "distinct domains", "client_error_ratio": "4xx ratio",
    "server_error_ratio": "5xx ratio", "bytes": "response bytes",
    "hour": "hour of day", "new_path": "new path",
}


def _epoch(value):
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("timestamps must have a timezone")
        return value.timestamp()
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid event timestamp: {value!r}") from exc
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    raise ValueError("timestamp must be a datetime or timestamp string")


def _iso(epoch):
    value = datetime.fromtimestamp(epoch, timezone.utc).replace(tzinfo=None)
    if value.microsecond:
        return value.isoformat(sep=" ", timespec="microseconds").rstrip("0")
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _present(value):
    return isinstance(value, str) and value not in ("", "-")


def _bytes(event):
    value = event.get("bytes")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    match = _APACHE_BYTES.match(event.get("raw_log") or "")
    return int(match.group(1)) if match and match.group(1) != "-" else None


def extract_features(events, known_paths=()):
    """Extract one source/IP/minute bucket; absent features are ``None``."""
    events = list(events)
    if not events:
        raise ValueError("a bucket must contain events")
    source = events[0]["event_type"]
    ip = events[0]["source_ip"]
    start = int(_epoch(events[0]["timestamp"]) // 60) * 60
    if source not in _SOURCES or any(
        event["event_type"] != source or event["source_ip"] != ip
        or _epoch(event["timestamp"]) // 60 * 60 != start for event in events
    ):
        raise ValueError("events must share a supported source, IP and minute")

    users = {event.get("username") for event in events if _present(event.get("username"))}
    paths = {event.get("path") for event in events if _present(event.get("path"))}
    domains = {event.get("domain") for event in events if _present(event.get("domain"))}
    features = {
        "event_count": len(events),
        "failed_ratio": sum(event.get("status") == "failed" for event in events) / len(events),
        "distinct_users": len(users),
        "distinct_paths": None, "distinct_domains": None,
        "client_error_ratio": None, "server_error_ratio": None, "bytes": None,
        "hour": datetime.fromtimestamp(start, timezone.utc).hour,
        "new_path": None,
    }
    if source == "apache_access":
        codes = [event.get("status_code") for event in events]
        valid_codes = [code for code in codes if isinstance(code, int) and not isinstance(code, bool)]
        sizes = [_bytes(event) for event in events]
        features.update({
            "distinct_paths": len(paths),
            "distinct_domains": len(domains) if domains else None,
            "client_error_ratio": sum(400 <= code < 500 for code in valid_codes) / len(valid_codes)
            if valid_codes else None,
            "server_error_ratio": sum(500 <= code < 600 for code in valid_codes) / len(valid_codes)
            if valid_codes else None,
            "bytes": sum(sizes) if all(size is not None for size in sizes) else None,
            "new_path": int(bool(paths.difference(known_paths))),
        })
    return features


def _hour_distance(first, second):
    distance = abs(first - second)
    return min(distance, 24 - distance)


def _hour_median(values):
    pivot = min(set(values), key=lambda hour: (
        sum(_hour_distance(hour, value) for value in values), hour
    ))
    offsets = [(value - pivot + 12) % 24 - 12 for value in values]
    return (pivot + median(offsets)) % 24


def _baselines(history, features):
    return {
        name: (_hour_median(values) if name == "hour" else median(values))
        for name in _FEATURES
        if features[name] is not None
        and (values := [row[name] for row in history if row[name] is not None])
    }


def _deviations(history, features, baselines):
    deviations = {}
    for name, baseline in baselines.items():
        values = [row[name] for row in history if row[name] is not None]
        distance = _hour_distance if name == "hour" else lambda first, second: abs(first - second)
        mad = median(distance(value, baseline) for value in values)
        scale = 1.4826 * mad if mad else max(1.0, abs(baseline) * 0.1)
        deviations[name] = distance(features[name], baseline) / scale
    return deviations


def _explanations(features, baselines, deviations):
    result = []
    for name in sorted(
        (name for name in deviations if deviations[name] > 0),
        key=lambda item: (-deviations[item], item),
    )[:3]:
        value, baseline = features[name], baselines[name]
        direction = "above" if value > baseline else "below" if value < baseline else "equal to"
        if baseline > 0 and value > baseline:
            text = f"{_LABELS[name]} {value / baseline:.1f}x above this entity's baseline"
        else:
            text = f"{_LABELS[name]} {value:g} {direction} baseline {baseline:g}"
        result.append({"feature": name, "value": value, "baseline": baseline, "explanation": text})
    return result


class AnomalyCore:
    """Standalone, persistent anomaly core; no live-pipeline side effects.

    Baselines and paths are scoped to a source/IP pair. Warm-up counts clean
    historical buckets for that pair. Entity, history and path limits use
    deterministic eviction; evicting an entity discards its baseline.
    """

    def __init__(self, *, clock=None, min_baseline=20, max_entities=1000,
                 max_history=500, max_paths=1024, random_state=42):
        if min(min_baseline, max_entities, max_history, max_paths) < 1:
            raise ValueError("warm-up and caps must be positive")
        if min_baseline > max_history:
            raise ValueError("warm-up cannot exceed baseline history cap")
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.min_baseline = min_baseline
        self.max_entities = max_entities
        self.max_history = max_history
        self.max_paths = max_paths
        self.random_state = random_state
        self._forest_class = None
        self._model_checked = False

    def _model(self):
        if not self._model_checked:
            try:
                from sklearn.ensemble import IsolationForest
            except ModuleNotFoundError as exc:
                if exc.name != "sklearn":
                    raise
                self._forest_class = None
            else:
                self._forest_class = IsolationForest
            self._model_checked = True
        return self._forest_class

    def status(self, source=None, source_ip=None):
        if (source is None) != (source_ip is None):
            raise ValueError("source and source_ip must be supplied together")
        with store._db() as conn:
            state = conn.execute("SELECT watermark,future_events FROM ml_state WHERE singleton=1").fetchone()
            entities = conn.execute("SELECT COUNT(*) FROM ml_entities").fetchone()[0]
            if source is None:
                count = conn.execute("SELECT COUNT(*) FROM ml_baseline_buckets").fetchone()[0]
                ready = conn.execute(
                    """SELECT COUNT(*) FROM (SELECT 1 FROM ml_baseline_buckets
                       GROUP BY source,source_ip HAVING COUNT(*)>=?)""", (self.min_baseline,)
                ).fetchone()[0]
                progress = None
            else:
                count = conn.execute(
                    "SELECT COUNT(*) FROM ml_baseline_buckets WHERE source=? AND source_ip=?",
                    (source, source_ip),
                ).fetchone()[0]
                ready = int(count >= self.min_baseline)
                progress = min(count / self.min_baseline, 1.0)
        return {
            "model": "isolation_forest" if self._model() else "mad_fallback",
            "baseline_buckets": count, "tracked_entities": entities,
            "warmup_required": self.min_baseline, "warmup_progress": progress,
            "ready_entities": ready,
            "threshold": ALERT_THRESHOLD,
            "watermark": _iso(state["watermark"]) if state and state["watermark"] is not None else None,
            "future_dated_events": state["future_events"] if state else 0,
        }

    def _score(self, history, features):
        baselines = _baselines(history, features)
        deviations = _deviations(history, features, baselines)
        robust_score = max(deviations.values(), default=0.0)
        forest = self._model()
        forest_score = None
        if forest and baselines:
            names = list(baselines)
            vectors = [[row[name] if row[name] is not None else baselines[name] for name in names]
                       for row in history]
            current = [[features[name] for name in names]]
            model = forest(random_state=self.random_state, contamination=0.05, n_jobs=1)
            model.fit(vectors)
            forest_score = -float(model.decision_function(current)[0])
        # A forest cannot distinguish unseen values when a training feature is constant.
        forest_outlier = forest_score is not None and forest_score > 0 and robust_score >= 3
        score = max(robust_score, ALERT_THRESHOLD + forest_score) if forest_outlier else robust_score
        return score, score >= ALERT_THRESHOLD, _explanations(features, baselines, deviations), forest_score

    def process(self, events=(), *, rule_windows=(), skip_late=False,
                retract_rules=False, on_staged=None, on_closed=None):
        """Ingest normalized events and return results for newly closed buckets.

        ``rule_windows`` contains dicts with source_ip, start and end timestamps;
        windows are half-open. By default late input is rejected. Live callers
        can explicitly skip late events and retract late rule-tainted baselines.
        Staging and closed-bucket callbacks run in their respective transactions.
        """
        with _process_lock:
            return self._process(events, rule_windows, skip_late, retract_rules, on_staged, on_closed)

    def _process(self, events, rule_windows, skip_late, retract_rules, on_staged, on_closed):
        now = _epoch(self.clock())
        normalized = []
        for event in events:
            if event.get("event_type") not in _SOURCES:
                continue
            if not _present(event.get("source_ip")):
                raise ValueError("supported events require a source_ip")
            timestamp = _epoch(event["timestamp"])
            normalized.append((event["event_type"], event["source_ip"], timestamp,
                               int(timestamp // 60) * 60,
                               json.dumps(event, sort_keys=True, default=_json_datetime)))
        windows = []
        for window in rule_windows:
            start, end = _epoch(window["start"]), _epoch(window["end"])
            if not _present(window.get("source_ip")) or end <= start:
                raise ValueError("rule windows require an IP and a nonempty interval")
            windows.append((window["source_ip"], start, end))

        with store.atomic():
            with store._db() as conn:
                conn.execute("INSERT OR IGNORE INTO ml_state(singleton) VALUES(1)")
                state = conn.execute("SELECT watermark FROM ml_state WHERE singleton=1").fetchone()
                old_watermark = state["watermark"]
                late = []
                if old_watermark is not None:
                    late = [item for item in normalized if item[3] + 60 < old_watermark]
                    if late and not skip_late:
                        raise ValueError("event arrived after its bucket closed")
                    if late:
                        normalized = [item for item in normalized if item[3] + 60 >= old_watermark]
                    late_windows = [window for window in windows
                                    if window[1] + 60 - window[1] % 60 < old_watermark]
                    if late_windows and not retract_rules:
                        raise ValueError("rule window arrived after an affected bucket closed")
                    for ip, start, end in late_windows:
                        self._retract_rule_window(conn, ip, start, end)
                conn.executemany(
                    "INSERT INTO ml_pending_events(source,source_ip,timestamp,bucket_start,event_json) VALUES(?,?,?,?,?)",
                    normalized,
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO ml_rule_windows(source_ip,start,end) VALUES(?,?,?)", windows,
                )
                future_count = sum(timestamp > now + 300 for _, _, timestamp, _, _ in normalized)
                candidate = conn.execute(
                    "SELECT MAX(timestamp) FROM ml_pending_events WHERE timestamp<=?", (now + 300,)
                ).fetchone()[0]
                watermark = max(value for value in (old_watermark, candidate) if value is not None) \
                    if old_watermark is not None or candidate is not None else None
                conn.execute("UPDATE ml_state SET watermark=?,future_events=future_events+? WHERE singleton=1",
                             (watermark, future_count))
                if on_staged:
                    on_staged(len(late))
                if watermark is None:
                    return []
                buckets = conn.execute(
                    """SELECT source,source_ip,bucket_start FROM ml_pending_events
                       WHERE bucket_start+60<? GROUP BY source,source_ip,bucket_start
                       ORDER BY bucket_start,source,source_ip""", (watermark,)
                ).fetchall()
        results = [self._close_bucket(bucket, on_closed) for bucket in buckets]
        with store._db() as conn:
            conn.execute("DELETE FROM ml_rule_windows WHERE end<=?", (watermark - 60,))
        return results

    def _retract_rule_window(self, conn, ip, start, end):
        sources = [row["source"] for row in conn.execute(
            """SELECT DISTINCT source FROM ml_baseline_buckets
               WHERE source_ip=? AND bucket_start<? AND bucket_start+60>?""", (ip, end, start)
        )]
        conn.execute(
            """DELETE FROM ml_baseline_buckets
               WHERE source_ip=? AND bucket_start<? AND bucket_start+60>?""", (ip, end, start)
        )
        for source in sources:
            paths = []
            for row in conn.execute(
                """SELECT bucket_start,features_json,paths_json,synthetic FROM ml_baseline_buckets
                   WHERE source=? AND source_ip=? ORDER BY bucket_start""", (source, ip)
            ):
                known = json.loads(row["paths_json"]) if row["paths_json"] else (
                    ["/health"] if row["synthetic"] and source == "apache_access" else []
                )
                if source == "apache_access":
                    features = json.loads(row["features_json"])
                    if row["synthetic"]:
                        features["new_path"] = 0
                    elif row["paths_json"] is None:
                        features["new_path"] = None
                    else:
                        features["new_path"] = int(bool(set(known).difference(paths)))
                    conn.execute(
                        """UPDATE ml_baseline_buckets SET features_json=?
                           WHERE source=? AND source_ip=? AND bucket_start=?""",
                        (json.dumps(features, sort_keys=True), source, ip, row["bucket_start"]),
                    )
                for path in known:
                    if path in paths:
                        paths.remove(path)
                    paths.append(path)
                paths = paths[-self.max_paths:]
            conn.execute(
                "UPDATE ml_entities SET paths_json=? WHERE source=? AND source_ip=?",
                (json.dumps(paths), source, ip),
            )

    def _close_bucket(self, bucket, on_closed):
        source, ip, start = bucket["source"], bucket["source_ip"], bucket["bucket_start"]
        with store._db() as conn:
            rows = conn.execute(
                """SELECT event_json FROM ml_pending_events
                   WHERE source=? AND source_ip=? AND bucket_start=? ORDER BY timestamp,id""",
                (source, ip, start),
            ).fetchall()
            events = [json.loads(row["event_json"]) for row in rows]
            entity = conn.execute(
                "SELECT paths_json FROM ml_entities WHERE source=? AND source_ip=?", (source, ip)
            ).fetchone()
            known_paths = json.loads(entity["paths_json"]) if entity else []
            history = [json.loads(row["features_json"]) for row in conn.execute(
                """SELECT features_json FROM ml_baseline_buckets WHERE source=? AND source_ip=?
                   AND bucket_start<? ORDER BY bucket_start""", (source, ip, start)
            )]
            poisoned = conn.execute(
                "SELECT 1 FROM ml_rule_windows WHERE source_ip=? AND start<? AND end>? LIMIT 1",
                (ip, start + 60, start),
            ).fetchone() is not None
        features = extract_features(events, known_paths)
        ready = len(history) >= self.min_baseline
        score, anomalous, explanations, model_score = (
            self._score(history, features) if ready else (None, False, [], None)
        )
        result = {
            "source": source, "source_ip": ip, "bucket_start": _iso(start),
            "bucket_end": _iso(start + 60), "usernames": sorted({
                event["username"] for event in events if _present(event.get("username"))
            }),
            "features": features, "baseline_buckets": len(history), "warm": ready,
            "score": score, "model_score": model_score,
            "anomalous": anomalous, "top_features": explanations,
            "excluded_by_rule": poisoned,
        }
        paths = []
        if not poisoned and not anomalous:
            path_times = {}
            for event in events:
                path = event.get("path")
                if _present(path):
                    path_times[path] = max(path_times.get(path, float("-inf")), _epoch(event["timestamp"]))
            for path in sorted(path_times, key=lambda value: (path_times[value], value)):
                if path in known_paths:
                    known_paths.remove(path)
                known_paths.append(path)
                paths.append(path)
            known_paths = known_paths[-self.max_paths:]
            paths = paths[-self.max_paths:]
        with store.atomic():
            with store._db() as conn:
                self._save_bucket(conn, source, ip, start, known_paths, paths, features, poisoned, anomalous)
                if on_closed:
                    on_closed(result)
        return result

    def _save_bucket(self, conn, source, ip, start, known_paths, paths, features, poisoned, anomalous):
        conn.execute(
            """DELETE FROM ml_baseline_buckets
               WHERE source=? AND source_ip=? AND bucket_start=? AND synthetic=1""",
            (source, ip, start),
        )
        conn.execute(
            """INSERT INTO ml_entities(source,source_ip,last_bucket,paths_json) VALUES(?,?,?,?)
               ON CONFLICT(source,source_ip) DO UPDATE SET last_bucket=excluded.last_bucket,
               paths_json=excluded.paths_json""",
            (source, ip, start, json.dumps(known_paths)),
        )
        if not poisoned and not anomalous:
            conn.execute(
                """INSERT INTO ml_baseline_buckets
                   (source,source_ip,bucket_start,features_json,paths_json) VALUES(?,?,?,?,?)""",
                (source, ip, start, json.dumps(features, sort_keys=True), json.dumps(paths)),
            )
            conn.execute(
                """DELETE FROM ml_baseline_buckets WHERE source=? AND source_ip=? AND bucket_start NOT IN
                   (SELECT bucket_start FROM ml_baseline_buckets WHERE source=? AND source_ip=?
                    ORDER BY bucket_start DESC LIMIT ?)""", (source, ip, source, ip, self.max_history)
            )
        conn.execute(
            """DELETE FROM ml_entities WHERE (source,source_ip) IN
               (SELECT source,source_ip FROM ml_entities ORDER BY last_bucket DESC,source,source_ip
                LIMIT -1 OFFSET ?)""", (self.max_entities,)
        )
        conn.execute(
            "DELETE FROM ml_pending_events WHERE source=? AND source_ip=? AND bucket_start=?",
            (source, ip, start),
        )

    def seed_baseline(self, source_ip, *, source="apache_access", buckets=None):
        """Add deterministic synthetic normal buckets for a demo entity."""
        if not _present(source_ip) or source not in _SOURCES:
            raise ValueError("a source IP and supported source are required")
        count = self.min_baseline if buckets is None else buckets
        if not isinstance(count, int) or isinstance(count, bool) or count < 1 or count > self.max_history:
            raise ValueError("synthetic bucket count must fit the history cap")
        end = int(_epoch(self.clock()) // 60) * 60
        with _process_lock, store.atomic():
            with store._db() as conn:
                existing = conn.execute(
                    "SELECT paths_json,last_bucket FROM ml_entities WHERE source=? AND source_ip=?",
                    (source, source_ip),
                ).fetchone()
                paths = json.loads(existing["paths_json"]) if existing else []
                if source == "apache_access" and "/health" not in paths:
                    paths = (paths + ["/health"])[-self.max_paths:]
                last = max(end - 120, existing["last_bucket"]) if existing else end - 120
                conn.execute(
                    """INSERT INTO ml_entities(source,source_ip,last_bucket,paths_json) VALUES(?,?,?,?)
                       ON CONFLICT(source,source_ip) DO UPDATE SET last_bucket=excluded.last_bucket,
                       paths_json=excluded.paths_json""", (source, source_ip, last, json.dumps(paths))
                )
                for index in range(count):
                    start = end - (count + 1 - index) * 60
                    if conn.execute(
                        "SELECT 1 FROM ml_rule_windows WHERE source_ip=? AND start<? AND end>? LIMIT 1",
                        (source_ip, start + 60, start),
                    ).fetchone():
                        continue
                    event = {
                        "timestamp": _iso(start), "source_ip": source_ip, "event_type": source,
                        "username": "demo" if source == "ssh_login" else "-",
                        "status": "success", "path": "/health" if source == "apache_access" else "",
                        "status_code": 200 if source == "apache_access" else None,
                        "bytes": 123 if source == "apache_access" else None,
                    }
                    features = extract_features([event], ["/health"])
                    conn.execute(
                        """INSERT OR IGNORE INTO ml_baseline_buckets
                           (source,source_ip,bucket_start,features_json,synthetic,paths_json) VALUES(?,?,?,?,1,?)""",
                        (source, source_ip, start, json.dumps(features, sort_keys=True),
                         json.dumps(["/health"] if source == "apache_access" else [])),
                    )
                conn.execute(
                    """DELETE FROM ml_baseline_buckets WHERE source=? AND source_ip=? AND bucket_start NOT IN
                       (SELECT bucket_start FROM ml_baseline_buckets WHERE source=? AND source_ip=?
                        ORDER BY bucket_start DESC LIMIT ?)""", (source, source_ip, source, source_ip, self.max_history)
                )
                conn.execute(
                    """DELETE FROM ml_entities WHERE (source,source_ip) IN
                       (SELECT source,source_ip FROM ml_entities ORDER BY last_bucket DESC,source,source_ip
                        LIMIT -1 OFFSET ?)""", (self.max_entities,)
                )
                if not conn.execute(
                    "SELECT 1 FROM ml_baseline_buckets WHERE source=? AND source_ip=? AND synthetic=1",
                    (source, source_ip),
                ).fetchone():
                    raise ValueError("No synthetic buckets could be seeded for this entity")
                conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('ml_demo_seeded','1')")


def _json_datetime(value):
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"not JSON serializable: {type(value).__name__}")
