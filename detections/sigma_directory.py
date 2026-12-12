"""Read candidate Sigma documents without following directory entries."""
import os
import stat

from detections.sigma_yaml import MAX_FILE_BYTES, UnsupportedYaml, load_rule_yaml
from live.tailer import _contains_control

MAX_RULE_FILES = 500
MAX_DIRECTORY_ENTRIES = 2000
MAX_DIRECTORY_DEPTH = 10


def read_sigma_directory(root):
    root = os.fspath(root)
    if not isinstance(root, str) or not root or _contains_control(root):
        raise ValueError("Invalid Sigma directory path")
    root = os.path.realpath(root)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    directory = os.open(root, flags | os.O_DIRECTORY)
    documents, unsupported = [], []
    file_count = entry_count = 0

    def walk(fd, relative, depth):
        nonlocal file_count, entry_count
        with os.scandir(fd) as entries:
            for entry in entries:
                entry_count += 1
                if entry_count > MAX_DIRECTORY_ENTRIES:
                    raise ValueError("Sigma directory exceeds 2,000 entries")
                name = entry.name
                path = f"{relative}/{name}" if relative else name
                if _contains_control(name) or "\\" in name:
                    unsupported.append({"path": path, "reason": "Invalid path component"})
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        unsupported.append({"path": path, "reason": "Symlinks are not allowed"})
                    elif stat.S_ISDIR(info.st_mode):
                        if depth >= MAX_DIRECTORY_DEPTH:
                            unsupported.append({"path": path, "reason": "Directory nesting exceeds 10"})
                            continue
                        child = os.open(name, flags | os.O_DIRECTORY, dir_fd=fd)
                        try:
                            walk(child, path, depth + 1)
                        finally:
                            os.close(child)
                    elif name.lower().endswith((".yaml", ".yml")):
                        file_count += 1
                        if file_count > MAX_RULE_FILES:
                            raise ValueError("Sigma directory exceeds 500 rule files")
                        if not stat.S_ISREG(info.st_mode):
                            unsupported.append({"path": path, "reason": "Rule file must be a regular file"})
                            continue
                        handle = os.open(name, flags | os.O_NONBLOCK, dir_fd=fd)
                        try:
                            opened = os.fstat(handle)
                            if not stat.S_ISREG(opened.st_mode):
                                raise UnsupportedYaml("Rule file must be a regular file")
                            if opened.st_size > MAX_FILE_BYTES:
                                raise UnsupportedYaml("File exceeds 64 KiB")
                            with os.fdopen(handle, "rb") as stream:
                                handle = -1
                                data = stream.read(MAX_FILE_BYTES + 1)
                            documents.append({"path": path, "document": load_rule_yaml(data)})
                        finally:
                            if handle != -1:
                                os.close(handle)
                except (OSError, UnsupportedYaml) as exc:
                    unsupported.append({"path": path, "reason": str(exc)})

    try:
        walk(directory, "", 0)
    finally:
        os.close(directory)
    return documents, unsupported
