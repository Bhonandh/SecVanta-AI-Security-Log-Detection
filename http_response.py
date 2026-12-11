"""Bounded reads for HTTP responses from external providers."""
from config import get_env

DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES = 1024 * 1024
try:
    MAX_UPSTREAM_RESPONSE_BYTES = int(
        get_env("MAX_UPSTREAM_RESPONSE_BYTES", str(DEFAULT_MAX_UPSTREAM_RESPONSE_BYTES))
    )
except ValueError as exc:
    raise ValueError("SECVANTA_MAX_UPSTREAM_RESPONSE_BYTES must be an integer") from exc
if MAX_UPSTREAM_RESPONSE_BYTES < 1:
    raise ValueError("SECVANTA_MAX_UPSTREAM_RESPONSE_BYTES must be positive")


def read_limited_response(response, max_bytes=None):
    limit = MAX_UPSTREAM_RESPONSE_BYTES if max_bytes is None else max_bytes
    if limit < 1:
        raise ValueError("Response size limit must be positive")
    headers = getattr(response, "headers", {})
    content_length = headers.get("Content-Length")
    declared_length = None
    if content_length is not None:
        try:
            declared_length = int(content_length)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid upstream Content-Length") from exc
        if declared_length < 0 or declared_length > limit:
            raise ValueError("Upstream response exceeds size limit")

    try:
        body = response.read(limit + 1)
    except TypeError:
        if hasattr(response, "headers"):
            raise ValueError("Upstream response does not support bounded reads")
        body = response.read()
    if not isinstance(body, bytes):
        raise ValueError("Invalid upstream response body")
    if len(body) > limit:
        raise ValueError("Upstream response exceeds size limit")
    if declared_length is not None and len(body) != declared_length:
        raise ValueError("Truncated upstream response")
    return body
