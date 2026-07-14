"""Shared HTTP/payload size limits for the direct and hub receivers.

Limits are checked as early as possible -- header size and the declared
``Content-Length`` are validated before a request body is read into memory,
so an oversized request is rejected with a clean 4xx/413 response instead of
allocating the full payload first.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


class PayloadTooLarge(ValueError):
    """A request field exceeded its configured size limit."""

    def __init__(self, message: str, limit: int):
        super().__init__(message)
        self.limit = limit


class HeaderTooLarge(ValueError):
    """The request's headers exceeded the configured total size limit."""

    def __init__(self, message: str, limit: int):
        super().__init__(message)
        self.limit = limit


@dataclass(frozen=True, slots=True)
class HttpLimits:
    max_header_bytes: int = 16 * 1024
    max_body_bytes: int = 2 * 1024 * 1024
    max_prompt_bytes: int = 256 * 1024
    max_file_encoded_bytes: int = 14 * 1024 * 1024
    max_file_decoded_bytes: int = 10 * 1024 * 1024
    max_result_bytes: int = 2 * 1024 * 1024
    max_json_depth: int = 16


DEFAULT_HTTP_LIMITS = HttpLimits()


def check_header_size(headers: Mapping[str, str], limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> None:
    total = sum(len(str(name)) + len(str(value)) for name, value in headers.items())
    if total > limits.max_header_bytes:
        raise HeaderTooLarge(f"headers exceed {limits.max_header_bytes} bytes", limits.max_header_bytes)


def content_length(headers: Mapping[str, str], limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> int:
    raw = headers.get("Content-Length")
    if raw is None:
        return 0
    try:
        length = int(raw)
    except (TypeError, ValueError):
        raise PayloadTooLarge("invalid Content-Length", limits.max_body_bytes) from None
    if length < 0:
        raise PayloadTooLarge("invalid Content-Length", limits.max_body_bytes)
    if length > limits.max_body_bytes:
        raise PayloadTooLarge(f"body exceeds {limits.max_body_bytes} bytes", limits.max_body_bytes)
    return length


def check_prompt_size(prompt: str, limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> None:
    size = len(prompt.encode("utf-8"))
    if size > limits.max_prompt_bytes:
        raise PayloadTooLarge(f"prompt exceeds {limits.max_prompt_bytes} bytes", limits.max_prompt_bytes)


def check_file_encoded_size(content_b64: str, limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> None:
    size = len(content_b64.encode("utf-8"))
    if size > limits.max_file_encoded_bytes:
        raise PayloadTooLarge(f"file payload exceeds {limits.max_file_encoded_bytes} bytes", limits.max_file_encoded_bytes)


def check_file_decoded_size(content: bytes, limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> None:
    if len(content) > limits.max_file_decoded_bytes:
        raise PayloadTooLarge(f"file exceeds {limits.max_file_decoded_bytes} bytes", limits.max_file_decoded_bytes)


def check_result_size(text: str, limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> None:
    size = len(text.encode("utf-8", errors="replace"))
    if size > limits.max_result_bytes:
        raise PayloadTooLarge(f"result output exceeds {limits.max_result_bytes} bytes", limits.max_result_bytes)


def check_json_depth(value: Any, limits: HttpLimits = DEFAULT_HTTP_LIMITS, _depth: int = 0) -> None:
    if _depth > limits.max_json_depth:
        raise PayloadTooLarge(f"json nesting exceeds depth {limits.max_json_depth}", limits.max_json_depth)
    if isinstance(value, dict):
        for child in value.values():
            check_json_depth(child, limits, _depth + 1)
    elif isinstance(value, list):
        for child in value:
            check_json_depth(child, limits, _depth + 1)


def read_limited_body(handler: Any, limits: HttpLimits = DEFAULT_HTTP_LIMITS) -> bytes:
    """Read a request body, enforcing header/body size limits before allocation.

    `handler` is a BaseHTTPRequestHandler-like object exposing `.headers` and
    `.rfile`. Raises HeaderTooLarge/PayloadTooLarge without reading the body
    when the declared size already exceeds the configured limit.
    """
    check_header_size(handler.headers, limits)
    length = content_length(handler.headers, limits)
    return handler.rfile.read(length) if length else b""
