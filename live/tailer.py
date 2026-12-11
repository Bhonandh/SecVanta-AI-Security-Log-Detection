"""Bounded, checkpointed polling of allowlisted log files."""
import errno
import hashlib
import os
import stat
import threading
import unicodedata

from collectors.mixed import parse_mixed_log_text
from config import get_env
from database import store

MAX_BATCH_LINES = 100
MAX_READ_BYTES = 256 * 1024
MAX_FILES = 32
HEAD_BYTES = 256


def _contains_control(value):
    return isinstance(value, str) and any(unicodedata.category(char) == "Cc" for char in value)


def validate_path(root, filename):
    if not isinstance(filename, str) or not filename or os.path.isabs(filename):
        raise ValueError("Log file must be a relative path")
    root = os.fspath(root)
    if not isinstance(root, str) or _contains_control(root):
        raise ValueError("Control characters are not allowed in the live directory path")
    if _contains_control(filename):
        raise ValueError("Control characters are not allowed in log file paths")
    parts = filename.split("/")
    if any(part in ("", ".", "..") or "\\" in part or "\x00" in part for part in parts):
        raise ValueError("Invalid log file path")
    root = os.path.realpath(root)
    resolved = os.path.realpath(os.path.join(root, filename))
    if os.path.commonpath((root, resolved)) != root:
        raise ValueError("Log file escapes the live directory")
    current = root
    for part in parts:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise ValueError("Symlinks are not allowed in log paths")
    return os.path.join(root, filename)


def _open_file(root, filename, *, append=False, create=True):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory = os.open(root, flags | os.O_DIRECTORY)
    try:
        parts = filename.split("/")
        for part in parts[:-1]:
            next_directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = next_directory
        file_flags = ((os.O_WRONLY | (os.O_CREAT if create else 0) | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW)
                      if append else flags | os.O_NONBLOCK)
        fd = os.open(parts[-1], file_flags, 0o640, dir_fd=directory)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError("Symlinks and non-directory path components are not allowed") from exc
        raise
    finally:
        os.close(directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Log file must be a regular file")
        return (os.fdopen(fd, "a", encoding="utf-8") if append else os.fdopen(fd, "rb")), info
    except BaseException:
        os.close(fd)
        raise


def _identity(info):
    return info.st_dev, info.st_ino


def _head(stream, size):
    return hashlib.sha256(os.pread(stream.fileno(), size, 0)).hexdigest() if size else ""


class LogTailer:
    """Poll relative paths; unconsumed bytes remain on disk or in an open rotated file."""

    def __init__(self, files, root=None, batch_lines=MAX_BATCH_LINES, quarantine_oversized=False):
        root = root if root is not None else get_env("LIVE_LOG_DIR")
        if not root:
            raise ValueError("SECVANTA_LIVE_LOG_DIR is not configured")
        root = os.fspath(root)
        if not isinstance(root, str) or _contains_control(root):
            raise ValueError("Control characters are not allowed in the live directory path")
        self.root = os.path.realpath(root)
        if not os.path.isdir(self.root):
            raise ValueError("Live log directory does not exist")
        if not 1 <= batch_lines <= MAX_BATCH_LINES:
            raise ValueError("Invalid batch size")
        if len(files) > MAX_FILES:
            raise ValueError("Too many log files")
        self.batch_lines = batch_lines
        self.quarantine_oversized = quarantine_oversized
        self.files = []
        seen = set()
        for item in files:
            filename = item["path"]
            path = validate_path(self.root, filename)
            source = item["source"]
            if source not in ("ssh", "apache", "auto"):
                raise ValueError("Unsupported live log source")
            if path in seen:
                raise ValueError("Duplicate live log path")
            seen.add(path)
            self.files.append({"path": filename, "source": source, "key": path})
        self._poll_lock = threading.Lock()
        self._streams = {}
        self._drained = {}

    def close(self):
        with self._poll_lock:
            for stream, _ in self._streams.values():
                stream.close()
            self._streams.clear()

    def _find_inode(self, device, inode):
        def walk_error(exc):
            raise exc

        for directory, dirs, filenames in os.walk(self.root, followlinks=False, onerror=walk_error):
            dirs[:] = sorted(name for name in dirs if not os.path.islink(os.path.join(directory, name)))
            for name in sorted(filenames):
                relative = os.path.relpath(os.path.join(directory, name), self.root)
                try:
                    validate_path(self.root, relative)
                    stream, info = _open_file(self.root, relative)
                except (FileNotFoundError, ValueError):
                    continue
                if _identity(info) == (device, inode):
                    return stream, relative
                stream.close()
        return None

    def _transition(self, item, stream, kind, detail, possible_gap=False, lines_drained=0):
        info = os.fstat(stream.fileno())
        from app import _ingest_lock

        with _ingest_lock, store.atomic():
            store.set_live_offset(item["key"], info.st_ino, info.st_dev, 0, 0, 0, "")
            store.add_live_ingestion_event(item["path"], kind, detail, lines_drained, possible_gap)

    def _initial_checkpoint(self, item, info):
        from app import _ingest_lock

        with _ingest_lock, store.atomic():
            store.set_live_offset(item["key"], info.st_ino, info.st_dev, 0, 0, 0, "")

    def _advance_quarantined_line(self, item, stream, info, offset, file_line, byte_count,
                                  display_path, *, started):
        from app import _ingest_lock

        new_offset = offset + byte_count
        head_size = min(new_offset, HEAD_BYTES)
        error = f"Unterminated oversized log line quarantined: {display_path!r}" if started else None
        with _ingest_lock, store.atomic():
            store.set_live_offset(
                item["key"], info.st_ino, info.st_dev, new_offset, file_line,
                head_size, _head(stream, head_size), discarding_line=True,
            )
            if started:
                store.add_live_ingestion_event(
                    item["path"], "oversized_line",
                    f"Quarantined an unterminated line after it exceeded {MAX_READ_BYTES} bytes",
                )
        return {
            "path": item["path"], "missing": False, "offset": new_offset,
            "lines_read": 0, "error": error,
        }

    def _read_batch(self, item, stream, display_path):
        from app import _parse_single_source, _process_analysis_events

        info = os.fstat(stream.fileno())
        previous = store.get_live_offset(item["key"])
        if previous and (previous["device"], previous["inode"]) == _identity(info):
            offset, file_line = previous["offset"], previous["line_number"]
            discarding_line = bool(previous.get("discarding_line", False))
            if (info.st_size < offset or
                    (previous["head_size"] and
                     _head(stream, previous["head_size"]) != previous["head_hash"])):
                self._transition(item, stream, "truncation", "File was truncated or rewritten", True)
                offset, file_line, discarding_line = 0, 0, False
        else:
            offset, file_line, discarding_line = 0, 0, False
        stream.seek(offset)
        data = stream.read(MAX_READ_BYTES + 1)
        position = 0
        lines = []
        if discarding_line:
            end = data.find(b"\n")
            if end < 0:
                if data:
                    return self._advance_quarantined_line(
                        item, stream, info, offset, file_line, len(data), display_path, started=False,
                    )
                return {"path": item["path"], "missing": False, "offset": offset, "lines_read": 0}
            position = end + 1
            file_line += 1
        while len(lines) < self.batch_lines:
            end = data.find(b"\n", position)
            if end < 0:
                break
            lines.append(data[position:end].removesuffix(b"\r").decode("utf-8", errors="replace"))
            position = end + 1
        if not lines:
            if len(data) - position > MAX_READ_BYTES:
                if not self.quarantine_oversized:
                    raise ValueError(f"Unterminated log line exceeds {MAX_READ_BYTES} bytes: {display_path!r}")
                return self._advance_quarantined_line(
                    item, stream, info, offset + position, file_line, len(data) - position,
                    display_path, started=True,
                )
            if position:
                new_offset = offset + position
                head_size = min(new_offset, HEAD_BYTES)
                from app import _ingest_lock

                with _ingest_lock, store.atomic():
                    store.set_live_offset(
                        item["key"], info.st_ino, info.st_dev, new_offset, file_line,
                        head_size, _head(stream, head_size),
                    )
                return {"path": item["path"], "missing": False, "offset": new_offset, "lines_read": 0}
            return {"path": item["path"], "missing": False, "offset": offset, "lines_read": 0}
        text = "\n".join(lines) + "\n"
        parsed = parse_mixed_log_text(text) if item["source"] == "auto" else _parse_single_source(text, item["source"])
        events, errors, ignored, lines_read, line_results, counts = parsed
        if lines_read != len(lines):
            raise ValueError(f"Unsupported line separator in {display_path!r}")
        new_offset = offset + position
        head_size = min(new_offset, HEAD_BYTES)
        checkpoint = {
            "path": item["key"], "inode": info.st_ino, "device": info.st_dev,
            "offset": new_offset, "file_line_number": file_line + len(lines),
            "display_path": display_path, "head_size": head_size, "head_hash": _head(stream, head_size),
        }
        result = _process_analysis_events(
            events, "live", "Live session", lines_read, errors, ignored,
            line_results=line_results, source_counts=counts, live_checkpoint=checkpoint,
        )
        return {**result, "path": item["path"], "missing": False, "offset": new_offset}

    def poll_once(self):
        from live.anomaly import drain

        results = []
        with self._poll_lock:
            drain()
            for item in self.files:
                validate_path(self.root, item["path"])
                try:
                    current, current_info = _open_file(self.root, item["path"])
                except FileNotFoundError:
                    current = current_info = None
                active = self._streams.get(item["key"])
                previous = store.get_live_offset(item["key"])
                if active is None:
                    if previous and (not current_info or _identity(current_info) !=
                                     (previous["device"], previous["inode"])):
                        active = self._find_inode(previous["device"], previous["inode"])
                        if active is None and current is not None:
                            self._transition(item, current, "possible_gap",
                                             "Rotated file missing after restart", True)
                    if active is None and current is not None:
                        if previous is None:
                            self._initial_checkpoint(item, current_info)
                        active, current = (current, item["path"]), None
                    if active is not None:
                        self._streams[item["key"]] = active
                if active is None:
                    results.append({"path": item["path"], "missing": True, "lines_read": 0})
                    continue
                stream, display_path = active
                info = os.fstat(stream.fileno())
                rotating = current_info is not None and _identity(info) != _identity(current_info)
                try:
                    if rotating and display_path == item["path"]:
                        found = self._find_inode(info.st_dev, info.st_ino)
                        if found:
                            found[0].close()
                            display_path = found[1]
                            self._streams[item["key"]] = (stream, display_path)
                    result = self._read_batch(item, stream, display_path)
                    results.append(result)
                    if rotating:
                        self._drained[item["key"]] = self._drained.get(item["key"], 0) + result["lines_read"]
                        offset = store.get_live_offset(item["key"])
                        position = offset["offset"] if offset and _identity(info) == (
                            offset["device"], offset["inode"]) else 0
                        size = os.fstat(stream.fileno()).st_size
                        incomplete = size > position and result["lines_read"] == 0
                        if size <= position or incomplete:
                            self._transition(item, current, "rotation",
                                             "Rotated file ended with an incomplete line" if incomplete
                                             else "Rotated file drained",
                                             possible_gap=incomplete,
                                             lines_drained=self._drained.pop(item["key"], 0))
                            stream.close()
                            self._streams[item["key"]] = (current, item["path"])
                            results.append(self._read_batch(item, current, item["path"]))
                            current = None
                    elif current is None and current_info is None:
                        result["missing"] = True
                finally:
                    if current is not None:
                        current.close()
        return results
