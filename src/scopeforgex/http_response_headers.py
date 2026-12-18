
"""Strict, offline HTTP/1.1 response-header validation.

This module parses a complete response-header section from bytes.
It does not read sockets, parse response bodies, decompress data,
follow redirects, or perform any network operations.

Only a conservative subset of HTTP/1.1 response framing is
supported. Unsupported or ambiguous framing fails closed.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy


@dataclass(frozen=True, slots=True)
class HTTPResponseHeaders:
    """Validated HTTP/1.1 status and response-header metadata."""

    status_code: int
    reason_phrase: str
    headers: tuple[tuple[str, str], ...]
    content_length: int | None
    connection_close: bool

    def get(self, name: str) -> str | None:
        """Retrieve a header by its case-insensitive field name."""
        if not isinstance(name, str):
            raise TypeError("header name must be a string")

        for field_name, value in self.headers:
            if field_name.lower() == name.lower():
                return value

        return None


def _is_header_name(name: bytes) -> bool:
    """Check the RFC HTTP token character subset."""
    allowed = (
        b"!#$%&'*+-.^_`|~"
        b"0123456789"
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        b"abcdefghijklmnopqrstuvwxyz"
    )

    return bool(name) and all(character in allowed for character in name)


def _parse_content_length(
    value: str,
    policy: HTTPRequestPolicy,
) -> int:
    """Validate a single decimal Content-Length value."""
    if not value or not value.isascii() or not value.isdecimal():
        raise AuthorizationError(
            "invalid HTTP Content-Length"
        )

    if len(value) > 20:
        raise AuthorizationError(
            "HTTP Content-Length exceeds supported size"
        )

    length = int(value)

    policy.require_response_body_size(length)

    return length


def parse_http_response_headers(
    data: bytes,
    policy: HTTPRequestPolicy,
) -> HTTPResponseHeaders:
    """Validate one complete HTTP/1.1 response-header section.

    The input must end at the first CRLFCRLF separator.
    Response body bytes must be handled by a separate bounded
    reader, not supplied to this parser.

    This parser deliberately rejects Transfer-Encoding,
    ambiguous Content-Length values, folded headers, and
    response headers without a valid HTTP/1.1 status line.
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    if not isinstance(policy, HTTPRequestPolicy):
        raise TypeError(
            "policy must be an HTTPRequestPolicy"
        )

    policy.require_response_header_size(len(data))

    if not data.endswith(b"\r\n\r\n"):
        raise AuthorizationError(
            "incomplete HTTP response headers"
        )

    if data.count(b"\r\n\r\n") != 1:
        raise AuthorizationError(
            "multiple HTTP header terminators"
        )

    if any(
        character == 0 or character > 126
        for character in data
    ):
        raise AuthorizationError(
            "HTTP response headers contain unsafe bytes"
        )

    lines = data[:-4].split(b"\r\n")

    if not lines or not lines[0]:
        raise AuthorizationError(
            "missing HTTP response status line"
        )

    status_line = lines[0]

    if not status_line.startswith(b"HTTP/1.1 "):
        raise AuthorizationError(
            "only HTTP/1.1 responses are supported"
        )

    status_parts = status_line.split(b" ", 2)

    if len(status_parts) < 2:
        raise AuthorizationError(
            "invalid HTTP response status line"
        )

    status_bytes = status_parts[1]

    if (
        len(status_bytes) != 3
        or not all(48 <= character <= 57 for character in status_bytes)
    ):
        raise AuthorizationError(
            "invalid HTTP response status code"
        )

    status_code = int(status_bytes)

    if not 100 <= status_code <= 599:
        raise AuthorizationError(
            "unsupported HTTP response status code"
        )

    reason_bytes = (
        status_parts[2] if len(status_parts) == 3 else b""
    )

    if any(
        character < 32 or character > 126
        for character in reason_bytes
    ):
        raise AuthorizationError(
            "invalid HTTP reason phrase"
        )

    headers: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    content_length: int | None = None
    connection_close = False

    for line in lines[1:]:
        if not line:
            raise AuthorizationError(
                "unexpected empty HTTP header line"
            )

        if line.startswith((b" ", b"\t")):
            raise AuthorizationError(
                "folded HTTP headers are unsupported"
            )

        if b":" not in line:
            raise AuthorizationError(
                "HTTP header is missing a colon"
            )

        raw_name, raw_value = line.split(b":", 1)

        if not _is_header_name(raw_name):
            raise AuthorizationError(
                "invalid HTTP header name"
            )

        if any(
            character < 32 and character != 9
            for character in raw_value
        ):
            raise AuthorizationError(
                "invalid HTTP header value"
            )

        name = raw_name.decode("ascii").lower()
        value = raw_value.decode("ascii").strip(" \t")

        if name in seen_names:
            raise AuthorizationError(
                "duplicate HTTP response header"
            )

        seen_names.add(name)

        if name == "transfer-encoding":
            raise AuthorizationError(
                "HTTP Transfer-Encoding is unsupported"
            )

        if name == "content-length":
            content_length = _parse_content_length(
                value,
                policy,
            )

        if name == "connection":
            tokens = [
                token.strip().lower()
                for token in value.split(",")
            ]

            if not tokens or any(not token for token in tokens):
                raise AuthorizationError(
                    "invalid HTTP Connection header"
                )

            connection_close = "close" in tokens

        headers.append((name, value))

    if status_code in (204, 304) or 100 <= status_code < 200:
        if content_length not in (None, 0):
            raise AuthorizationError(
                "bodyless HTTP status has nonzero Content-Length"
            )

    return HTTPResponseHeaders(
        status_code=status_code,
        reason_phrase=reason_bytes.decode("ascii"),
        headers=tuple(headers),
        content_length=content_length,
        connection_close=connection_close,
    )
