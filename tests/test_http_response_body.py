
"""Offline regression tests for bounded HTTP response-body validation."""

from dataclasses import FrozenInstanceError, replace
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_body import (
    HTTPResponseBody,
    validate_http_response_body,
)
from scopeforgex.http_response_headers import (
    HTTPResponseHeaders,
    parse_http_response_headers,
)


def headers(
    *,
    status: int = 200,
    content_length: int | None = 5,
) -> HTTPResponseHeaders:
    """Construct validated synthetic response-header metadata."""
    data = f"HTTP/1.1 {status} Test\r\n".encode("ascii")

    if content_length is not None:
        data += f"Content-Length: {content_length}\r\n".encode(
            "ascii"
        )

    data += b"\r\n"

    return parse_http_response_headers(
        data,
        HTTPRequestPolicy(),
    )


def validate(
    body: bytes,
    *,
    status: int = 200,
    content_length: int | None = 5,
    method: str = "GET",
    policy: HTTPRequestPolicy | None = None,
) -> HTTPResponseBody:
    """Validate synthetic response bytes under a bounded policy."""
    return validate_http_response_body(
        headers=headers(
            status=status,
            content_length=content_length,
        ),
        body=body,
        request_method=method,
        policy=policy if policy is not None else HTTPRequestPolicy(),
    )


def test_exact_length_response() -> None:
    """A body matching Content-Length is accepted."""
    result = validate(b"hello")

    assert result.status_code == 200
    assert result.content == b"hello"
    assert result.content_length == 5
    assert result.is_empty is False


def test_empty_get_response() -> None:
    """A GET response may explicitly contain zero bytes."""
    result = validate(b"", content_length=0)

    assert result.content == b""
    assert result.content_length == 0
    assert result.is_empty is True


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"a",
        b"hello",
        b"\x00\x01\x02\x03\xff",
        b"\r\n\r\nx",
    ],
)
def test_matching_body_lengths(body: bytes) -> None:
    """Arbitrary binary content is accepted at the declared length."""
    result = validate(
        body,
        content_length=len(body),
    )

    assert result.content == body
    assert result.content_length == len(body)


@pytest.mark.parametrize(
    ("body", "declared"),
    [
        (b"", 1),
        (b"a", 0),
        (b"abc", 2),
        (b"abc", 4),
        (b"hello", 10),
        (b"abcdef", 5),
    ],
)
def test_mismatched_content_lengths(
    body: bytes,
    declared: int,
) -> None:
    """Short and oversized bodies are rejected."""
    with pytest.raises(AuthorizationError, match="length"):
        validate(body, content_length=declared)


def test_missing_content_length_rejected() -> None:
    """Ordinary responses require an explicit supported body length."""
    with pytest.raises(AuthorizationError, match="Content-Length"):
        validate(
            b"hello",
            content_length=None,
        )


def test_missing_content_length_even_for_empty_get() -> None:
    """An empty GET response still requires explicit framing."""
    with pytest.raises(AuthorizationError, match="Content-Length"):
        validate(
            b"",
            content_length=None,
        )


@pytest.mark.parametrize(
    "declared",
    [None, 0, 5, 100],
)
def test_head_response_has_no_body(
    declared: int | None,
) -> None:
    """HEAD may advertise GET length without transmitting a body."""
    result = validate(
        b"",
        method="HEAD",
        content_length=declared,
    )

    assert result.content == b""
    assert result.content_length == 0
    assert result.is_empty is True


@pytest.mark.parametrize(
    "body",
    [b"x", b"hello", b"\x00"],
)
def test_head_response_with_body_rejected(body: bytes) -> None:
    """HEAD responses must not contain body bytes."""
    with pytest.raises(AuthorizationError, match="must not"):
        validate(
            body,
            method="HEAD",
            content_length=len(body),
        )


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_without_body(status: int) -> None:
    """Bodyless response statuses accept empty content."""
    result = validate(
        b"",
        status=status,
        content_length=0,
    )

    assert result.status_code == status
    assert result.is_empty is True


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_without_content_length(
    status: int,
) -> None:
    """Bodyless statuses do not require Content-Length."""
    result = validate(
        b"",
        status=status,
        content_length=None,
    )

    assert result.content_length == 0


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_with_body_rejected(status: int) -> None:
    """Bodyless statuses cannot carry response-body bytes."""
    with pytest.raises(AuthorizationError, match="must not"):
        validate(
            b"x",
            status=status,
            content_length=0,
        )


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", ""],
)
def test_unauthorized_request_methods(method: str) -> None:
    """Unsupported request methods cannot validate response bodies."""
    with pytest.raises(AuthorizationError, match="method"):
        validate(
            b"hello",
            method=method,
        )


def test_get_only_policy_rejects_head() -> None:
    """The configured method allowlist is enforced."""
    with pytest.raises(AuthorizationError, match="method"):
        validate(
            b"",
            method="HEAD",
            content_length=0,
            policy=HTTPRequestPolicy(
                allowed_methods=("GET",),
            ),
        )


def test_body_at_configured_limit() -> None:
    """A body exactly at the configured maximum is accepted."""
    body = b"a" * 1024

    result = validate(
        body,
        content_length=1024,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    assert result.content_length == 1024


def test_actual_body_exceeds_configured_limit() -> None:
    """Actual response bytes must respect the configured maximum."""
    with pytest.raises(AuthorizationError, match="body"):
        validate_http_response_body(
            headers=headers(content_length=0),
            body=b"a" * 1025,
            request_method="GET",
            policy=HTTPRequestPolicy(
                max_response_body_bytes=1024,
            ),
        )


def test_declared_length_exceeds_configured_limit() -> None:
    """Declared lengths are rechecked against the active policy."""
    with pytest.raises(AuthorizationError, match="body"):
        validate_http_response_body(
            headers=headers(content_length=1025),
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(
                max_response_body_bytes=1024,
            ),
        )


def test_zero_body_limit() -> None:
    """A zero-byte policy permits only empty response bodies."""
    result = validate(
        b"",
        content_length=0,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=0,
        ),
    )

    assert result.is_empty is True


def test_zero_body_limit_rejects_data() -> None:
    """A zero-byte policy rejects nonempty response bodies."""
    with pytest.raises(AuthorizationError, match="body"):
        validate(
            b"x",
            content_length=1,
            policy=HTTPRequestPolicy(
                max_response_body_bytes=0,
            ),
        )


def test_tampered_negative_content_length() -> None:
    """Manually altered negative framing metadata is rejected."""
    altered = replace(
        headers(),
        content_length=-1,
    )

    with pytest.raises(AuthorizationError, match="negative"):
        validate_http_response_body(
            headers=altered,
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_content_length_type() -> None:
    """Noninteger Content-Length metadata is rejected."""
    altered = replace(
        headers(),
        content_length=True,
    )

    with pytest.raises(TypeError, match="Content-Length"):
        validate_http_response_body(
            headers=altered,
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


@pytest.mark.parametrize(
    "status",
    [0, 99, 600, 999],
)
def test_tampered_invalid_status_code(status: int) -> None:
    """Status metadata must remain within HTTP's supported range."""
    altered = replace(
        headers(),
        status_code=status,
    )

    with pytest.raises(AuthorizationError, match="status"):
        validate_http_response_body(
            headers=altered,
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_status_code_type() -> None:
    """Boolean status values cannot masquerade as integers."""
    altered = replace(
        headers(),
        status_code=True,
    )

    with pytest.raises(TypeError, match="status"):
        validate_http_response_body(
            headers=altered,
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_headers_type() -> None:
    """The validator requires parsed response-header metadata."""
    with pytest.raises(TypeError, match="headers"):
        validate_http_response_body(
            headers=None,  # type: ignore[arg-type]
            body=b"",
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_body_type() -> None:
    """The response body must be immutable bytes."""
    with pytest.raises(TypeError, match="body"):
        validate_http_response_body(
            headers=headers(),
            body="hello",  # type: ignore[arg-type]
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_policy_type() -> None:
    """The validator requires a valid request policy."""
    with pytest.raises(TypeError, match="policy"):
        validate_http_response_body(
            headers=headers(),
            body=b"hello",
            request_method="GET",
            policy=None,  # type: ignore[arg-type]
        )


def test_result_is_immutable() -> None:
    """Validated response metadata cannot be reassigned."""
    result = validate(b"hello")

    with pytest.raises(FrozenInstanceError):
        result.content = b"changed"  # type: ignore[misc]


def test_validation_has_no_network_side_effects() -> None:
    """Validation operates entirely on supplied response bytes."""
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
        result = validate(b"hello")

    assert result.content == b"hello"
    lookup.assert_not_called()
    connection.assert_not_called()
