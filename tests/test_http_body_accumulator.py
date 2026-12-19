
"""Offline regression tests for bounded HTTP body accumulation."""

from dataclasses import replace
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_body_accumulator import HTTPBodyAccumulator
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_headers import (
    HTTPResponseHeaders,
    parse_http_response_headers,
)


def make_headers(
    *,
    status: int = 200,
    content_length: int | None = 5,
) -> HTTPResponseHeaders:
    """Build validated HTTP response headers without network access."""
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


def make_accumulator(
    *,
    status: int = 200,
    content_length: int | None = 5,
    method: str = "GET",
    policy: HTTPRequestPolicy | None = None,
) -> HTTPBodyAccumulator:
    """Construct a bounded accumulator with synthetic metadata."""
    return HTTPBodyAccumulator(
        headers=make_headers(
            status=status,
            content_length=content_length,
        ),
        request_method=method,
        policy=policy if policy is not None else HTTPRequestPolicy(),
    )


def test_initial_state() -> None:
    """A new accumulator starts empty and active."""
    accumulator = make_accumulator()

    assert accumulator.received_bytes == 0
    assert accumulator.is_finished is False
    assert accumulator.is_failed is False


def test_single_chunk() -> None:
    """A complete response can arrive in one chunk."""
    accumulator = make_accumulator()

    accumulator.append(b"hello")
    result = accumulator.finish()

    assert result.content == b"hello"
    assert result.content_length == 5
    assert accumulator.is_finished is True
    assert accumulator.is_failed is False
    assert accumulator.received_bytes == 0


def test_multiple_chunks() -> None:
    """Several chunks are accumulated in order."""
    accumulator = make_accumulator()

    accumulator.append(b"he")
    assert accumulator.received_bytes == 2

    accumulator.append(b"ll")
    assert accumulator.received_bytes == 4

    accumulator.append(b"o")
    assert accumulator.received_bytes == 5

    result = accumulator.finish()

    assert result.content == b"hello"


def test_empty_chunks() -> None:
    """Empty chunks do not change the accumulated length."""
    accumulator = make_accumulator()

    accumulator.append(b"")
    accumulator.append(b"hello")
    accumulator.append(b"")

    assert accumulator.received_bytes == 5
    assert accumulator.finish().content == b"hello"


def test_binary_response() -> None:
    """Binary data is preserved without text decoding."""
    body = b"\x00\xff\r\n\x01"
    accumulator = make_accumulator(
        content_length=len(body),
    )

    accumulator.append(body[:2])
    accumulator.append(body[2:])

    assert accumulator.finish().content == body


def test_empty_get_response() -> None:
    """An explicitly empty GET response can be finalized."""
    accumulator = make_accumulator(content_length=0)

    result = accumulator.finish()

    assert result.is_empty is True
    assert result.content_length == 0


def test_exact_declared_length() -> None:
    """The declared Content-Length is an inclusive limit."""
    accumulator = make_accumulator(content_length=5)

    accumulator.append(b"hello")

    assert accumulator.received_bytes == 5
    assert accumulator.finish().content_length == 5


def test_exceed_declared_length() -> None:
    """A chunk exceeding Content-Length is rejected before storage."""
    accumulator = make_accumulator(content_length=5)

    accumulator.append(b"hello")

    with pytest.raises(AuthorizationError, match="Content-Length"):
        accumulator.append(b"!")

    assert accumulator.is_failed is True
    assert accumulator.received_bytes == 0


def test_single_oversized_chunk() -> None:
    """One oversized chunk invalidates the accumulator."""
    accumulator = make_accumulator(content_length=5)

    with pytest.raises(AuthorizationError, match="Content-Length"):
        accumulator.append(b"hello!")

    assert accumulator.is_failed is True
    assert accumulator.received_bytes == 0


def test_configured_size_limit() -> None:
    """A body exactly at the configured size limit is accepted."""
    accumulator = make_accumulator(
        content_length=1024,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    accumulator.append(b"a" * 512)
    accumulator.append(b"b" * 512)

    result = accumulator.finish()

    assert result.content_length == 1024


def test_actual_bytes_exceed_policy() -> None:
    """The policy limit is checked before a chunk is buffered."""
    accumulator = make_accumulator(
        content_length=1024,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    accumulator.append(b"a" * 1024)

    with pytest.raises(AuthorizationError, match="body"):
        accumulator.append(b"x")

    assert accumulator.is_failed is True
    assert accumulator.received_bytes == 0


def test_declared_length_exceeds_policy_at_initialization() -> None:
    """Oversized declarations are rejected before accumulation."""
    with pytest.raises(AuthorizationError, match="body"):
        make_accumulator(
            content_length=1025,
            policy=HTTPRequestPolicy(
                max_response_body_bytes=1024,
            ),
        )


def test_zero_length_policy() -> None:
    """A zero-byte policy permits an explicitly empty response."""
    accumulator = make_accumulator(
        content_length=0,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=0,
        ),
    )

    assert accumulator.finish().is_empty is True


def test_zero_length_policy_rejects_data() -> None:
    """A zero-byte policy rejects nonempty chunks."""
    accumulator = make_accumulator(
        content_length=0,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=0,
        ),
    )

    with pytest.raises(AuthorizationError):
        accumulator.append(b"x")

    assert accumulator.is_failed is True


def test_truncated_response() -> None:
    """Finalization rejects fewer bytes than declared."""
    accumulator = make_accumulator(content_length=5)

    accumulator.append(b"abc")

    with pytest.raises(AuthorizationError, match="length"):
        accumulator.finish()

    assert accumulator.is_failed is True
    assert accumulator.received_bytes == 0
    assert accumulator.is_finished is False


def test_truncated_response_without_chunks() -> None:
    """Missing an entire expected body also fails finalization."""
    accumulator = make_accumulator(content_length=5)

    with pytest.raises(AuthorizationError, match="length"):
        accumulator.finish()

    assert accumulator.is_failed is True


def test_missing_content_length() -> None:
    """Ordinary responses require supported explicit framing."""
    with pytest.raises(AuthorizationError, match="Content-Length"):
        make_accumulator(content_length=None)


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_accepts_empty_body(status: int) -> None:
    """Bodyless statuses can be finalized without body bytes."""
    accumulator = make_accumulator(
        status=status,
        content_length=None,
    )

    result = accumulator.finish()

    assert result.status_code == status
    assert result.is_empty is True


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_rejects_bytes(status: int) -> None:
    """Any nonempty chunk violates a bodyless response."""
    accumulator = make_accumulator(
        status=status,
        content_length=0,
    )

    with pytest.raises(AuthorizationError, match="must not"):
        accumulator.append(b"x")

    assert accumulator.is_failed is True


def test_head_with_advertised_length() -> None:
    """HEAD can advertise a length without transmitting content."""
    accumulator = make_accumulator(
        method="HEAD",
        content_length=100,
    )

    result = accumulator.finish()

    assert result.content == b""
    assert result.content_length == 0


def test_head_rejects_body_bytes() -> None:
    """HEAD responses must remain empty."""
    accumulator = make_accumulator(
        method="HEAD",
        content_length=5,
    )

    with pytest.raises(AuthorizationError, match="must not"):
        accumulator.append(b"x")

    assert accumulator.is_failed is True


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", ""],
)
def test_disallowed_methods(method: str) -> None:
    """Method authorization is enforced during initialization."""
    with pytest.raises(AuthorizationError, match="method"):
        make_accumulator(method=method)


def test_get_only_policy_rejects_head() -> None:
    """The configured method allowlist is respected."""
    with pytest.raises(AuthorizationError, match="method"):
        make_accumulator(
            method="HEAD",
            content_length=0,
            policy=HTTPRequestPolicy(
                allowed_methods=("GET",),
            ),
        )


def test_append_invalid_type() -> None:
    """Only immutable bytes may be appended."""
    accumulator = make_accumulator()

    with pytest.raises(TypeError, match="bytes"):
        accumulator.append("hello")  # type: ignore[arg-type]

    assert accumulator.is_failed is True
    assert accumulator.received_bytes == 0


def test_append_bytearray_rejected() -> None:
    """Mutable bytearrays are not accepted as input chunks."""
    accumulator = make_accumulator()

    with pytest.raises(TypeError, match="bytes"):
        accumulator.append(bytearray(b"hello"))  # type: ignore[arg-type]

    assert accumulator.is_failed is True


def test_failed_accumulator_cannot_resume() -> None:
    """A rejected chunk permanently invalidates the accumulator."""
    accumulator = make_accumulator()

    with pytest.raises(AuthorizationError):
        accumulator.append(b"hello!")

    with pytest.raises(AuthorizationError, match="failed"):
        accumulator.append(b"hello")

    with pytest.raises(AuthorizationError, match="failed"):
        accumulator.finish()


def test_finished_accumulator_rejects_append() -> None:
    """Appending after successful finalization is forbidden."""
    accumulator = make_accumulator()

    accumulator.append(b"hello")
    accumulator.finish()

    with pytest.raises(AuthorizationError, match="finalized"):
        accumulator.append(b"x")

    assert accumulator.is_finished is True
    assert accumulator.is_failed is False


def test_finished_accumulator_rejects_second_finish() -> None:
    """A response can only be finalized once."""
    accumulator = make_accumulator()

    accumulator.append(b"hello")
    accumulator.finish()

    with pytest.raises(AuthorizationError, match="finalized"):
        accumulator.finish()

    assert accumulator.is_finished is True


def test_invalid_headers_type() -> None:
    """Initialization requires validated response metadata."""
    with pytest.raises(TypeError, match="headers"):
        HTTPBodyAccumulator(
            headers=None,  # type: ignore[arg-type]
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_policy_type() -> None:
    """Initialization requires a valid request policy."""
    with pytest.raises(TypeError, match="policy"):
        HTTPBodyAccumulator(
            headers=make_headers(),
            request_method="GET",
            policy=None,  # type: ignore[arg-type]
        )


def test_tampered_negative_content_length() -> None:
    """Negative framing metadata is rejected."""
    altered = replace(
        make_headers(),
        content_length=-1,
    )

    with pytest.raises(AuthorizationError, match="negative"):
        HTTPBodyAccumulator(
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_content_length_type() -> None:
    """Boolean values cannot masquerade as declared lengths."""
    altered = replace(
        make_headers(),
        content_length=True,
    )

    with pytest.raises(TypeError, match="Content-Length"):
        HTTPBodyAccumulator(
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


@pytest.mark.parametrize(
    "status",
    [0, 99, 600, 999],
)
def test_tampered_invalid_status(status: int) -> None:
    """Invalid status metadata cannot initialize accumulation."""
    altered = replace(
        make_headers(),
        status_code=status,
    )

    with pytest.raises(AuthorizationError, match="status"):
        HTTPBodyAccumulator(
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_status_type() -> None:
    """A boolean cannot masquerade as an HTTP status code."""
    altered = replace(
        make_headers(),
        status_code=True,
    )

    with pytest.raises(TypeError, match="status"):
        HTTPBodyAccumulator(
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_bodyless_status_with_tampered_length() -> None:
    """Bodyless statuses cannot declare a nonzero length."""
    altered = replace(
        make_headers(status=204, content_length=0),
        content_length=1,
    )

    with pytest.raises(AuthorizationError, match="bodyless"):
        HTTPBodyAccumulator(
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_accumulation_has_no_network_side_effects() -> None:
    """All accumulation and finalization occur offline."""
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
        accumulator = make_accumulator()
        accumulator.append(b"he")
        accumulator.append(b"llo")
        result = accumulator.finish()

    assert result.content == b"hello"
    lookup.assert_not_called()
    connection.assert_not_called()
