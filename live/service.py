"""Lifecycle and status for the live polling worker."""
import asyncio
import logging
import os
import time

from config import get_env
from database import store
from live.tailer import LogTailer, _identity, _open_file, validate_path

logger = logging.getLogger(__name__)
POLL_SECONDS = 1.0


class LiveManager:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._stop = asyncio.Event()
        self._task = None
        self._tailer = None
        self._error = None
        self._rate_sample = None

    @property
    def running(self):
        return self._task is not None and not self._task.done()

    async def restore(self):
        config = await asyncio.to_thread(store.get_live_configuration)
        if config["running"]:
            try:
                await self.start()
            except (OSError, ValueError) as exc:
                self._error = str(exc)
                logger.error("Unable to resume live monitoring: %s", exc)
                await asyncio.to_thread(store.save_live_configuration, config["files"], False)

    async def configure(self, files, ai_auto=None):
        async with self._lock:
            if files is None:
                if ai_auto is None:
                    raise ValueError("Provide files or ai_auto")
                config = await asyncio.to_thread(store.get_live_configuration)
                await asyncio.to_thread(store.save_live_configuration, config["files"], config["running"], ai_auto)
            else:
                if self.running:
                    raise RuntimeError("Stop live monitoring before changing its configuration")
                monitor = await asyncio.to_thread(LogTailer, files)
                monitor.close()
                await asyncio.to_thread(store.save_live_configuration, files, False, ai_auto)
            self._error = None

    async def start(self):
        async with self._lock:
            if self.running:
                return
            config = await asyncio.to_thread(store.get_live_configuration)
            if not config["files"]:
                raise ValueError("Configure at least one live log file")
            monitor = await asyncio.to_thread(LogTailer, config["files"], quarantine_oversized=True)
            try:
                await asyncio.to_thread(store.save_live_configuration, config["files"], True)
            except BaseException:
                monitor.close()
                raise
            self._tailer = monitor
            self._stop = asyncio.Event()
            self._error = None
            self._rate_sample = None
            self._task = asyncio.create_task(self._run(monitor, config["files"]))

    async def stop(self, persist=True):
        async with self._lock:
            if persist:
                config = await asyncio.to_thread(store.get_live_configuration)
                await asyncio.to_thread(store.save_live_configuration, config["files"], False)
            if self.running:
                self._stop.set()
                await self._task

    async def _run(self, monitor, files):
        try:
            while not self._stop.is_set():
                results = await asyncio.to_thread(monitor.poll_once)
                recoverable_error = next((item["error"] for item in results if item.get("error")), None)
                if recoverable_error:
                    self._error = recoverable_error
                    logger.warning("%s", recoverable_error)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=POLL_SECONDS)
                except asyncio.TimeoutError:
                    pass
        except Exception as exc:
            self._error = str(exc)
            logger.exception("Live monitoring stopped after an error")
            await asyncio.to_thread(store.save_live_configuration, files, False)
        finally:
            await asyncio.to_thread(monitor.close)
            if self._tailer is monitor:
                self._tailer = None

    @staticmethod
    def _files_status(files, monitor):
        root = get_env("LIVE_LOG_DIR")
        if not root and files:
            raise ValueError("SECVANTA_LIVE_LOG_DIR is not configured")
        root = os.path.realpath(root) if root else None
        if monitor is not None:
            with monitor._poll_lock:
                return LiveManager._read_files_status(files, root, monitor)
        return LiveManager._read_files_status(files, root, None)

    @staticmethod
    def _read_files_status(files, root, monitor):
        result = []
        for item in files:
            key = validate_path(root, item["path"])
            offset = store.get_live_offset(key)
            try:
                stream, info = _open_file(root, item["path"])
            except FileNotFoundError:
                info = None
            else:
                stream.close()
            position = offset["offset"] if offset else 0
            matching = info and offset and _identity(info) == (offset["device"], offset["inode"])
            lag = max(0, info.st_size - position) if matching else info.st_size if info else 0
            active = monitor._streams.get(key) if monitor else None
            if active and not matching and offset:
                active_info = os.fstat(active[0].fileno())
                if _identity(active_info) == (offset["device"], offset["inode"]):
                    lag += max(0, active_info.st_size - position)
            result.append({**item, "missing": info is None, "inode": offset["inode"] if offset else None,
                           "offset": position, "file_line_number": offset["line_number"] if offset else 0,
                           "lag_bytes": lag})
        return result

    async def status(self):
        config = await asyncio.to_thread(store.get_live_configuration)
        summary = await asyncio.to_thread(store.get_live_summary)
        files = await asyncio.to_thread(self._files_status, config["files"], self._tailer)
        file_stats = await asyncio.to_thread(store.get_live_file_stats)
        files = [{
            **item,
            **file_stats.get(item["path"], {
                "lines_processed": 0, "parse_errors": 0, "rotations": 0,
                "truncations": 0, "oversized_lines": 0, "possible_gap": False,
            }),
        } for item in files]
        events = await asyncio.to_thread(store.get_live_ingestion_events, 50)
        storage = await asyncio.to_thread(store.get_retention_status)
        now = time.monotonic()
        rate = 0.0
        if self.running and self._rate_sample:
            elapsed = now - self._rate_sample[0]
            if elapsed > 0:
                rate = max(0, summary["lines_processed"] - self._rate_sample[1]) / elapsed
        self._rate_sample = (now, summary["lines_processed"])
        return {**summary, "running": self.running, "files": files, "lines_per_second": rate,
                "lag_bytes": sum(item["lag_bytes"] for item in files), "storage": storage,
                "last_error": self._error, "ingestion_events": events}
