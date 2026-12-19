
"""Offline integration tests for bounded HTTP response reading."""

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_reader import (
    HTTPReadResponse,
    HTTPResponseReader,
)


class FakeReceiver:
    """In-memory receiver that respects recv(max_bytes)."""

    def __init__(
        self,
        data: bytes,
        *,
        fragment_size: int | None = None,
    ) -> None:
        self.remaining = data
        self.fragment_size = fragment_size
        self.requests: list[int] = []

    def recv(self, max_bytes: int) -> bytes:
        self.requests.append(max_bytes)

        count = max_bytes

        if self.fragment_size is not None:
            count = min(count, self.fragment_size)

        chunk = self.remaining[:count]
        self.remaining = self.remaining[count:]

        return chunk


class OversizedReceiver:
    """Receiver that violates the requested byte count."""

    def recv(self, max_bytes: int) -> bytes:
        return b"x" * (max_bytes + 1)


class InvalidTypeReceiver:
    """Receiver that returns text instead of bytes."""

    def recv(self, max_bytes: int) -> str:
        return "invalid"


class ErrorReceiver:
    """Receiver that simulates a transport failure."""

    def recv(self, max_bytes: int) -> bytes:
        raise OSError("simulated receive failure")


class FailAfterHeaderReceiver:
    """Provide headers, then raise during body reception."""

    def __init__(self, header: bytes) -> None:
        self.header = header
        self.calls = 0

    def recv(self, max_bytes: int) -> bytes:
        self.calls += 1

        if self.calls == 1:
            return self.header[:max_bytes]

        raise OSError("body receive failure")


def response(
    *,
    status: int = 200,
    content_length: int | None = 5,
    body: bytes = b"hello",
) -> bytes:
    """Build a synthetic HTTP/1.1 response."""
    data = f"HTTP/1.1 {status} Test\r\n".encode("ascii")

    if content_length is not None:
        data += f"Content-Length: {content_length}\r\n".encode(
            "ascii"
        )

    return data + b"\r\n" + body


def make_reader(
    receiver: object,
    *,
    method: str = "GET",
    policy: HTTPRequestPolicy | None = None,
    header_chunk_size: int = 4096,
    body_chunk_size: int = 16384,
) -> HTTPResponseReader:
    """Construct a reader using an injected receiver."""
    return HTTPResponseReader(
        receiver=receiver,  # type: ignore[arg-type]
        request_method=method,
        policy=policy if policy is not None else HTTPRequestPolicy(),
        header_chunk_size=header_chunk_size,
        body_chunk_size=body_chunk_size,
    )


def test_initial_state() -> None:
    """Reader construction performs no receive operations."""
    receiver = FakeReceiver(response())
    reader = make_reader(receiver)

    assert reader.is_started is False
    assert reader.is_failed is False
    assert receiver.requests == []


def test_complete_response() -> None:
    """Headers and body are validated together."""
    receiver = FakeReceiver(response())
    result = make_reader(receiver).read()

    assert isinstance(result, HTTPReadResponse)
    assert result.headers.status_code == 200
    assert result.headers.content_length == 5
    assert result.body.content == b"hello"
    assert result.body.content_length == 5
    assert result.header_bytes > 0


def test_body_buffered_with_headers() -> None:
    """A body prefix received with headers is preserved."""
    data = response()
    receiver = FakeReceiver(data)

    result = make_reader(receiver).read()

    assert result.body.content == b"hello"
    assert receiver.remaining == b""
    assert receiver.requests == [4096]


def test_fragmented_headers_and_body() -> None:
    """Arbitrary fragmentation does not corrupt response data."""
    receiver = FakeReceiver(
        response(),
        fragment_size=1,
    )

    result = make_reader(
        receiver,
        header_chunk_size=8,
        body_chunk_size=3,
    ).read()

    assert result.headers.status_code == 200
    assert result.body.content == b"hello"
    assert receiver.remaining == b""


@pytest.mark.parametrize(
    "fragment_size",
    [1, 2, 3, 5, 7, 11],
)
def test_multiple_fragment_sizes(fragment_size: int) -> None:
    """Response framing survives different transport fragments."""
    receiver = FakeReceiver(
        response(body=b"hello"),
        fragment_size=fragment_size,
    )

    result = make_reader(
        receiver,
        header_chunk_size=16,
        body_chunk_size=2,
    ).read()

    assert result.body.content == b"hello"


def test_body_spans_buffer_and_later_receives() -> None:
    """Already-buffered bytes count toward the declared length."""
    receiver = FakeReceiver(response(body=b"hello"))

    result = make_reader(
        receiver,
        header_chunk_size=32,
        body_chunk_size=2,
    ).read()

    assert result.body.content == b"hello"
    assert result.body.content_length == 5


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"a",
        b"hello",
        b"\x00\xff\r\n\x01",
        b"0123456789",
    ],
)
def test_binary_response_bodies(body: bytes) -> None:
    """The integrated reader preserves arbitrary binary content."""
    receiver = FakeReceiver(
        response(
            content_length=len(body),
            body=body,
        )
    )

    result = make_reader(receiver).read()

    assert result.body.content == body
    assert result.body.content_length == len(body)


def test_empty_get_response() -> None:
    """An explicitly empty GET response is valid."""
    receiver = FakeReceiver(
        response(content_length=0, body=b"")
    )

    result = make_reader(receiver).read()

    assert result.body.is_empty is True
    assert result.body.content_length == 0


def test_body_exceeds_content_length_in_header_buffer() -> None:
    """Excess buffered bytes are rejected before further reading."""
    receiver = FakeReceiver(
        response(content_length=5, body=b"hello!")
    )
    reader = make_reader(receiver)

    with pytest.raises(AuthorizationError):
        reader.read()

    assert reader.is_failed is True


def test_body_exceeds_content_length_after_fragmentation() -> None:
    """The reader stops at the declared boundary."""
    receiver = FakeReceiver(
        response(content_length=5, body=b"helloEXTRA"),
        fragment_size=1,
    )

    result = make_reader(
        receiver,
        header_chunk_size=1,
        body_chunk_size=2,
    ).read()

    assert result.body.content == b"hello"
    assert receiver.remaining == b"EXTRA"


def test_truncated_body() -> None:
    """EOF before the declared body length is rejected."""
    receiver = FakeReceiver(
        response(content_length=10, body=b"hello")
    )
    reader = make_reader(receiver)

    with pytest.raises(AuthorizationError, match="ended"):
        reader.read()

    assert reader.is_failed is True


def test_truncated_headers() -> None:
    """Incomplete headers cannot produce a response."""
    reader = make_reader(
        FakeReceiver(b"HTTP/1.1 200 OK\r\n")
    )

    with pytest.raises(AuthorizationError, match="terminator"):
        reader.read()

    assert reader.is_failed is True


def test_missing_content_length() -> None:
    """Ordinary responses require explicit supported framing."""
    reader = make_reader(
        FakeReceiver(
            response(content_length=None, body=b"hello")
        )
    )

    with pytest.raises(AuthorizationError, match="Content-Length"):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.0 200 OK\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 ABC Test\r\n\r\n",
        b"HTTP/1.1 600 Test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nInvalidHeader\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
    ],
)
def test_invalid_response_headers(data: bytes) -> None:
    """Malformed response metadata fails before body acceptance."""
    reader = make_reader(FakeReceiver(data))

    with pytest.raises(AuthorizationError):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_statuses(status: int) -> None:
    """Bodyless statuses are accepted without body bytes."""
    receiver = FakeReceiver(
        response(
            status=status,
            content_length=None,
            body=b"",
        )
    )

    result = make_reader(receiver).read()

    assert result.headers.status_code == status
    assert result.body.is_empty is True


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_rejects_buffered_body(
    status: int,
) -> None:
    """Unexpected buffered bytes violate bodyless framing."""
    reader = make_reader(
        FakeReceiver(
            response(
                status=status,
                content_length=0,
                body=b"x",
            )
        )
    )

    with pytest.raises(AuthorizationError, match="must not"):
        reader.read()


def test_head_response_without_body() -> None:
    """HEAD may advertise a length without sending body bytes."""
    receiver = FakeReceiver(
        response(content_length=100, body=b"")
    )

    result = make_reader(
        receiver,
        method="HEAD",
    ).read()

    assert result.body.is_empty is True
    assert result.body.content_length == 0


def test_head_response_rejects_buffered_body() -> None:
    """Buffered body bytes are forbidden for HEAD."""
    reader = make_reader(
        FakeReceiver(
            response(content_length=5, body=b"hello")
        ),
        method="HEAD",
    )

    with pytest.raises(AuthorizationError, match="must not"):
        reader.read()


def test_body_at_policy_limit() -> None:
    """A body exactly at the configured limit is accepted."""
    body = b"a" * 1024
    receiver = FakeReceiver(
        response(content_length=1024, body=body),
        fragment_size=128,
    )

    result = make_reader(
        receiver,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
        body_chunk_size=128,
    ).read()

    assert result.body.content == body


def test_declared_body_exceeds_policy() -> None:
    """Oversized declared bodies fail before completion."""
    reader = make_reader(
        FakeReceiver(
            response(content_length=1025, body=b"")
        ),
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    with pytest.raises(AuthorizationError, match="body"):
        reader.read()


def test_header_size_limit() -> None:
    """Oversized header sections are rejected."""
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"X-Pad: "
        + b"a" * 2000
        + b"\r\n\r\n"
    )

    reader = make_reader(
        FakeReceiver(data),
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    )

    with pytest.raises(AuthorizationError):
        reader.read()


def test_receiver_exceeds_requested_bytes() -> None:
    """A receiver cannot violate recv(max_bytes)."""
    reader = make_reader(
        OversizedReceiver(),
        header_chunk_size=8,
    )

    with pytest.raises(AuthorizationError, match="exceeded"):
        reader.read()

    assert reader.is_failed is True


def test_receiver_returns_invalid_type() -> None:
    """A receiver must return bytes."""
    reader = make_reader(InvalidTypeReceiver())

    with pytest.raises(TypeError, match="bytes"):
        reader.read()

    assert reader.is_failed is True


def test_receiver_exception() -> None:
    """Transport exceptions invalidate the reader."""
    reader = make_reader(ErrorReceiver())

    with pytest.raises(OSError, match="simulated"):
        reader.read()

    assert reader.is_failed is True


def test_exception_during_body_read() -> None:
    """Failures after header parsing are propagated."""
    header = response(
        content_length=5,
        body=b"",
    )
    receiver = FailAfterHeaderReceiver(header)
    reader = make_reader(receiver)

    with pytest.raises(OSError, match="body receive failure"):
        reader.read()

    assert reader.is_failed is True


def test_reader_cannot_be_reused_after_success() -> None:
    """A completed reader is single-use."""
    reader = make_reader(FakeReceiver(response()))

    reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is False


def test_reader_cannot_be_reused_after_failure() -> None:
    """A failed reader cannot resume."""
    reader = make_reader(FakeReceiver(b""))

    with pytest.raises(AuthorizationError):
        reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "chunk_size",
    [1, 2, 1024, 16384, 65536],
)
def test_valid_body_chunk_sizes(chunk_size: int) -> None:
    """Supported body chunk sizes can read a complete response."""
    reader = make_reader(
        FakeReceiver(response()),
        body_chunk_size=chunk_size,
    )

    assert reader.read().body.content == b"hello"


@pytest.mark.parametrize(
    "chunk_size",
    [0, -1, 65537, 1000000],
)
def test_invalid_body_chunk_sizes(chunk_size: int) -> None:
    """Out-of-range body chunk sizes are rejected."""
    with pytest.raises(AuthorizationError, match="body_chunk_size"):
        make_reader(
            FakeReceiver(response()),
            body_chunk_size=chunk_size,
        )


@pytest.mark.parametrize(
    "chunk_size",
    [True, False, 1.5, "4096", None],
)
def test_invalid_body_chunk_size_types(
    chunk_size: object,
) -> None:
    """Only actual integers may configure body read sizes."""
    with pytest.raises(TypeError, match="body_chunk_size"):
        make_reader(
            FakeReceiver(response()),
            body_chunk_size=chunk_size,  # type: ignore[arg-type]
        )


def test_invalid_receiver() -> None:
    """A callable recv method is required."""
    with pytest.raises(TypeError, match="receiver"):
        make_reader(object())


def test_invalid_policy() -> None:
    """A valid request policy is required."""
    with pytest.raises(TypeError, match="policy"):
        HTTPResponseReader(
            receiver=FakeReceiver(response()),
            request_method="GET",
            policy=None,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", ""],
)
def test_unauthorized_methods(method: str) -> None:
    """Unsupported methods are rejected before reading."""
    with pytest.raises(AuthorizationError, match="method"):
        make_reader(
            FakeReceiver(response()),
            method=method,
        )


def test_result_is_immutable() -> None:
    """Validated response metadata cannot be reassigned."""
    result = make_reader(
        FakeReceiver(response())
    ).read()

    with pytest.raises(FrozenInstanceError):
        result.header_bytes = 0  # type: ignore[misc]


def test_no_network_side_effects() -> None:
    """The integrated reader uses only the injected receiver."""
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
        reader = make_reader(
            FakeReceiver(response()),
            header_chunk_size=8,
            body_chunk_size=2,
        )
        result = reader.read()

    assert result.body.content == b"hello"
    lookup.assert_not_called()
    connection.assert_not_called()
