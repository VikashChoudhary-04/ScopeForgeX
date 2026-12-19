
"""Offline regression tests for HTTP/1.1 response-header validation."""

from dataclasses import FrozenInstanceError

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_headers import (
    HTTPResponseHeaders,
    parse_http_response_headers,
)


def parse(
    data: bytes,
    *,
    policy: HTTPRequestPolicy | None = None,
) -> HTTPResponseHeaders:
    """Parse response headers under the default bounded policy."""
    return parse_http_response_headers(
        data,
        policy if policy is not None else HTTPRequestPolicy(),
    )


def test_minimal_response() -> None:
    """A complete HTTP/1.1 status line needs no additional fields."""
    result = parse(b"HTTP/1.1 200 OK\r\n\r\n")

    assert result.status_code == 200
    assert result.reason_phrase == "OK"
    assert result.headers == ()
    assert result.content_length is None
    assert result.connection_close is False


def test_response_with_content_length() -> None:
    """A valid declared body length is recorded."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 123\r\n"
        b"\r\n"
    )

    assert result.content_length == 123
    assert result.get("content-length") == "123"


def test_zero_content_length() -> None:
    """A zero-length response is valid."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 0\r\n"
        b"\r\n"
    )

    assert result.content_length == 0


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (100, "Continue"),
        (101, "Switching Protocols"),
        (200, "OK"),
        (201, "Created"),
        (204, "No Content"),
        (301, "Moved Permanently"),
        (302, "Found"),
        (304, "Not Modified"),
        (400, "Bad Request"),
        (401, "Unauthorized"),
        (403, "Forbidden"),
        (404, "Not Found"),
        (429, "Too Many Requests"),
        (500, "Internal Server Error"),
        (503, "Service Unavailable"),
    ],
)
def test_valid_status_codes(
    status: int,
    reason: str,
) -> None:
    """Supported three-digit status codes parse correctly."""
    data = f"HTTP/1.1 {status} {reason}\r\n\r\n".encode("ascii")

    result = parse(data)

    assert result.status_code == status
    assert result.reason_phrase == reason


def test_empty_reason_phrase() -> None:
    """The reason phrase may be omitted."""
    result = parse(b"HTTP/1.1 200\r\n\r\n")

    assert result.status_code == 200
    assert result.reason_phrase == ""


def test_header_names_are_case_insensitive() -> None:
    """Stored names are normalized for lookup."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        b"CoNtEnT-TyPe: text/plain\r\n"
        b"\r\n"
    )

    assert result.get("content-type") == "text/plain"
    assert result.get("CONTENT-TYPE") == "text/plain"
    assert result.get("missing") is None


def test_multiple_distinct_headers() -> None:
    """Distinct headers retain their order and values."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 5\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )

    assert result.headers == (
        ("content-type", "text/plain"),
        ("content-length", "5"),
        ("connection", "close"),
    )
    assert result.connection_close is True


@pytest.mark.parametrize(
    "value",
    [
        b"close",
        b"Close",
        b"keep-alive, close",
        b"close, keep-alive",
    ],
)
def test_connection_close_tokens(value: bytes) -> None:
    """Connection-close detection is case insensitive."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        + b"Connection: "
        + value
        + b"\r\n\r\n"
    )

    assert result.connection_close is True


@pytest.mark.parametrize(
    "value",
    [b"keep-alive", b"upgrade"],
)
def test_connection_without_close(value: bytes) -> None:
    """Other connection tokens do not imply close."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        + b"Connection: "
        + value
        + b"\r\n\r\n"
    )

    assert result.connection_close is False


@pytest.mark.parametrize(
    "value",
    [b"", b",", b"close,", b",close", b"close,,upgrade"],
)
def test_invalid_connection_tokens(value: bytes) -> None:
    """Empty connection tokens are rejected."""
    with pytest.raises(AuthorizationError, match="Connection"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            + b"Connection: "
            + value
            + b"\r\n\r\n"
        )


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"HTTP/1.1 200 OK",
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 200 OK\n\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n",
    ],
)
def test_incomplete_header_sections(data: bytes) -> None:
    """Headers require the exact CRLFCRLF terminator."""
    with pytest.raises(AuthorizationError):
        parse(data)


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.0 200 OK\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/3 200 OK\r\n\r\n",
        b"NOTHTTP 200 OK\r\n\r\n",
        b"http/1.1 200 OK\r\n\r\n",
    ],
)
def test_unsupported_protocol_versions(data: bytes) -> None:
    """Only HTTP/1.1 response status lines are supported."""
    with pytest.raises(AuthorizationError):
        parse(data)


@pytest.mark.parametrize(
    "status",
    [
        b"99",
        b"099",
        b"600",
        b"999",
        b"ABC",
        b"20A",
        b"2000",
        b"-20",
    ],
)
def test_invalid_status_codes(status: bytes) -> None:
    """Status codes must contain three decimal digits in range."""
    with pytest.raises(AuthorizationError):
        parse(b"HTTP/1.1 " + status + b" OK\r\n\r\n")


@pytest.mark.parametrize(
    "reason",
    [
        b"OK\x00",
        b"OK\x01",
        b"OK\tTest",
        b"OK\x7f",
        b"OK\xff",
    ],
)
def test_invalid_reason_phrases(reason: bytes) -> None:
    """Unsafe reason-phrase bytes are rejected."""
    with pytest.raises(AuthorizationError):
        parse(b"HTTP/1.1 200 " + reason + b"\r\n\r\n")


@pytest.mark.parametrize(
    "name",
    [
        b"",
        b"Content Length",
        b"Content@Length",
        b"Content/Length",
        b"Content:Length",
        b"Content\tLength",
        b"Content\x00Length",
        b"Content\xffLength",
    ],
)
def test_invalid_header_names(name: bytes) -> None:
    """Header field names must use HTTP token characters."""
    with pytest.raises(AuthorizationError):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            + name
            + b": value\r\n\r\n"
        )


@pytest.mark.parametrize(
    "value",
    [
        b"value\x00",
        b"value\x01",
        b"value\nInjected",
        b"value\x7f",
        b"value\xff",
    ],
)
def test_invalid_header_values(value: bytes) -> None:
    """Control and non-ASCII bytes cannot bypass validation."""
    with pytest.raises(AuthorizationError):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"X-Test: "
            + value
            + b"\r\n\r\n"
        )


def test_header_without_colon() -> None:
    """Every header must contain a name/value separator."""
    with pytest.raises(AuthorizationError, match="colon"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"InvalidHeader\r\n"
            b"\r\n"
        )


def test_folded_header_rejected() -> None:
    """Legacy folded headers are unsupported."""
    with pytest.raises(AuthorizationError, match="folded"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"X-Test: first\r\n"
            b" second\r\n"
            b"\r\n"
        )


def test_duplicate_content_length_rejected() -> None:
    """Duplicate Content-Length fields fail even when identical."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 5\r\n"
            b"content-length: 5\r\n"
            b"\r\n"
        )


def test_duplicate_other_header_rejected() -> None:
    """The conservative parser rejects all duplicate field names."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"X-Test: one\r\n"
            b"X-Test: two\r\n"
            b"\r\n"
        )


@pytest.mark.parametrize(
    "value",
    [
        b"",
        b"-1",
        b"+1",
        b"1.0",
        b"1, 1",
        b"1 2",
        b"abc",
        b"0x10",
        b"999999999999999999999",
    ],
)
def test_invalid_content_length(value: bytes) -> None:
    """Content-Length must be one bounded decimal integer."""
    with pytest.raises(AuthorizationError):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: "
            + value
            + b"\r\n\r\n"
        )


def test_content_length_exceeds_policy() -> None:
    """Declared body size must respect the configured maximum."""
    with pytest.raises(AuthorizationError, match="body"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 1025\r\n"
            b"\r\n",
            policy=HTTPRequestPolicy(
                max_response_body_bytes=1024,
            ),
        )


def test_content_length_at_policy_limit() -> None:
    """A declared body size equal to the limit is permitted."""
    result = parse(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 1024\r\n"
        b"\r\n",
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    assert result.content_length == 1024


@pytest.mark.parametrize(
    "value",
    [b"chunked", b"identity", b"gzip", b"chunked, gzip"],
)
def test_transfer_encoding_rejected(value: bytes) -> None:
    """Unsupported transfer encodings fail closed."""
    with pytest.raises(AuthorizationError, match="Transfer-Encoding"):
        parse(
            b"HTTP/1.1 200 OK\r\n"
            b"Transfer-Encoding: "
            + value
            + b"\r\n\r\n"
        )


@pytest.mark.parametrize("status", [100, 101, 102, 103, 204, 304])
def test_bodyless_status_with_zero_length(status: int) -> None:
    """Bodyless statuses may declare zero length."""
    result = parse(
        f"HTTP/1.1 {status} Test\r\n".encode("ascii")
        + b"Content-Length: 0\r\n\r\n"
    )

    assert result.content_length == 0


@pytest.mark.parametrize("status", [100, 101, 102, 103, 204, 304])
def test_bodyless_status_with_nonzero_length(status: int) -> None:
    """The conservative parser rejects nonzero bodyless lengths."""
    with pytest.raises(AuthorizationError, match="bodyless"):
        parse(
            f"HTTP/1.1 {status} Test\r\n".encode("ascii")
            + b"Content-Length: 1\r\n\r\n"
        )


def test_header_section_exceeds_policy() -> None:
    """The parser rejects oversized response-header sections."""
    data = (
        b"HTTP/1.1 200 OK\r\n"
        + b"X-Large: "
        + b"a" * 1100
        + b"\r\n\r\n"
    )

    with pytest.raises(AuthorizationError, match="headers"):
        parse(
            data,
            policy=HTTPRequestPolicy(
                max_response_header_bytes=1024,
            ),
        )


def test_header_section_at_policy_limit() -> None:
    """A complete section exactly at the configured limit is valid."""
    prefix = b"HTTP/1.1 200 OK\r\nX-Pad: "
    suffix = b"\r\n\r\n"
    padding = b"a" * (1024 - len(prefix) - len(suffix))
    data = prefix + padding + suffix

    assert len(data) == 1024

    result = parse(
        data,
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    )

    assert result.status_code == 200


def test_body_bytes_are_not_accepted() -> None:
    """The parser accepts only the header section, not a body."""
    with pytest.raises(AuthorizationError):
        parse(b"HTTP/1.1 200 OK\r\n\r\nhello")


def test_invalid_input_type() -> None:
    """Only bytes are accepted as response-header input."""
    with pytest.raises(TypeError, match="data"):
        parse_http_response_headers(
            "HTTP/1.1 200 OK\r\n\r\n",  # type: ignore[arg-type]
            HTTPRequestPolicy(),
        )


def test_invalid_policy_type() -> None:
    """The parser requires a valid request policy."""
    with pytest.raises(TypeError, match="policy"):
        parse_http_response_headers(
            b"HTTP/1.1 200 OK\r\n\r\n",
            None,  # type: ignore[arg-type]
        )


def test_header_lookup_invalid_type() -> None:
    """Header lookup rejects non-string names."""
    result = parse(b"HTTP/1.1 200 OK\r\n\r\n")

    with pytest.raises(TypeError, match="name"):
        result.get(None)  # type: ignore[arg-type]


def test_response_metadata_is_immutable() -> None:
    """Parsed response metadata cannot be reassigned."""
    result = parse(b"HTTP/1.1 200 OK\r\n\r\n")

    with pytest.raises(FrozenInstanceError):
        result.status_code = 500  # type: ignore[misc]


def test_parser_has_no_network_side_effects() -> None:
    """Parsing supplied bytes does not initiate network activity."""
    from unittest.mock import patch

    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as lookup,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as connection,
    ):
        result = parse(b"HTTP/1.1 200 OK\r\n\r\n")

    assert result.status_code == 200
    lookup.assert_not_called()
    connection.assert_not_called()
