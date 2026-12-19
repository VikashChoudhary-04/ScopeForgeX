
"""Offline regression tests for bounded HTTP response-body reading."""

from collections.abc import Callable
from dataclasses import replace
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_body_reader import HTTPBodyReader
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_headers import (
    HTTPResponseHeaders,
    parse_http_response_headers,
)


class FakeReceiver:
    """In-memory receiver that respects the requested byte limit."""

    def __init__(self, data: bytes) -> None:
        self.remaining = data
        self.requests: list[int] = []

    def recv(self, max_bytes: int) -> bytes:
        self.requests.append(max_bytes)
        chunk = self.remaining[:max_bytes]
        self.remaining = self.remaining[max_bytes:]
        return chunk


class FragmentedReceiver:
    """Return at most a fixed number of bytes per receive call."""

    def __init__(self, data: bytes, fragment_size: int) -> None:
        self.remaining = data
        self.fragment_size = fragment_size
        self.requests: list[int] = []

    def recv(self, max_bytes: int) -> bytes:
        self.requests.append(max_bytes)
        count = min(max_bytes, self.fragment_size)
        chunk = self.remaining[:count]
        self.remaining = self.remaining[count:]
        return chunk


class OversizedReceiver:
    """Deliberately violate the recv(max_bytes) contract."""

    def recv(self, max_bytes: int) -> bytes:
        return b"x" * (max_bytes + 1)


class InvalidTypeReceiver:
    """Deliberately return a non-bytes value."""

    def recv(self, max_bytes: int) -> str:
        return "invalid"


class ErrorReceiver:
    """Simulate a transport exception during reception."""

    def recv(self, max_bytes: int) -> bytes:
        raise OSError("simulated receive failure")


class CountingReceiver:
    """Track whether the reader attempts any receive operations."""

    def __init__(self) -> None:
        self.calls = 0

    def recv(self, max_bytes: int) -> bytes:
        self.calls += 1
        return b""


def make_headers(
    *,
    status: int = 200,
    content_length: int | None = 5,
) -> HTTPResponseHeaders:
    """Build validated synthetic HTTP response headers."""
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


def make_reader(
    receiver: object,
    *,
    status: int = 200,
    content_length: int | None = 5,
    method: str = "GET",
    chunk_size: int = 16384,
    policy: HTTPRequestPolicy | None = None,
) -> HTTPBodyReader:
    """Create an offline reader using an injected receiver."""
    return HTTPBodyReader(
        receiver=receiver,  # type: ignore[arg-type]
        headers=make_headers(
            status=status,
            content_length=content_length,
        ),
        request_method=method,
        policy=policy if policy is not None else HTTPRequestPolicy(),
        chunk_size=chunk_size,
    )


def test_initial_state() -> None:
    """A newly constructed reader has not consumed any bytes."""
    receiver = FakeReceiver(b"hello")
    reader = make_reader(receiver)

    assert reader.is_started is False
    assert reader.is_failed is False
    assert reader.received_bytes == 0
    assert receiver.requests == []


def test_single_receive() -> None:
    """A complete short body can be read in one operation."""
    receiver = FakeReceiver(b"hello")
    reader = make_reader(receiver)

    result = reader.read()

    assert result.content == b"hello"
    assert result.content_length == 5
    assert receiver.requests == [5]
    assert reader.is_started is True
    assert reader.is_failed is False


def test_multiple_bounded_receives() -> None:
    """The final request is limited to the remaining byte count."""
    receiver = FakeReceiver(b"hello")
    reader = make_reader(
        receiver,
        chunk_size=2,
    )

    result = reader.read()

    assert result.content == b"hello"
    assert receiver.requests == [2, 2, 1]


def test_fragmented_receiver() -> None:
    """Partial receives are accumulated until the body is complete."""
    receiver = FragmentedReceiver(
        b"hello",
        fragment_size=1,
    )
    reader = make_reader(
        receiver,
        chunk_size=4,
    )

    result = reader.read()

    assert result.content == b"hello"
    assert receiver.requests == [4, 4, 3, 2, 1]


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
def test_binary_bodies(body: bytes) -> None:
    """Binary content is returned unchanged."""
    receiver = FakeReceiver(body)
    reader = make_reader(
        receiver,
        content_length=len(body),
        chunk_size=3,
    )

    result = reader.read()

    assert result.content == body
    assert result.content_length == len(body)


def test_empty_response_does_not_call_recv() -> None:
    """An explicitly empty response requires no receive calls."""
    receiver = CountingReceiver()
    reader = make_reader(
        receiver,
        content_length=0,
    )

    result = reader.read()

    assert result.is_empty is True
    assert receiver.calls == 0


def test_reader_does_not_consume_extra_bytes() -> None:
    """Bytes beyond Content-Length remain with the receiver."""
    receiver = FakeReceiver(b"helloEXTRA")
    reader = make_reader(
        receiver,
        content_length=5,
    )

    result = reader.read()

    assert result.content == b"hello"
    assert receiver.remaining == b"EXTRA"
    assert receiver.requests == [5]


def test_truncated_response() -> None:
    """Unexpected EOF before Content-Length causes failure."""
    receiver = FakeReceiver(b"abc")
    reader = make_reader(
        receiver,
        content_length=5,
    )

    with pytest.raises(AuthorizationError, match="ended"):
        reader.read()

    assert reader.is_started is True
    assert reader.is_failed is True


def test_empty_receiver_with_nonzero_length() -> None:
    """Immediate EOF is rejected for a nonempty declared body."""
    reader = make_reader(
        FakeReceiver(b""),
        content_length=5,
    )

    with pytest.raises(AuthorizationError, match="ended"):
        reader.read()

    assert reader.is_failed is True


def test_oversized_receiver_result() -> None:
    """A receiver cannot return more bytes than requested."""
    reader = make_reader(
        OversizedReceiver(),
        content_length=5,
        chunk_size=2,
    )

    with pytest.raises(AuthorizationError, match="exceeded"):
        reader.read()

    assert reader.is_failed is True


def test_invalid_receiver_result_type() -> None:
    """A receiver returning text violates the byte-stream contract."""
    reader = make_reader(
        InvalidTypeReceiver(),
    )

    with pytest.raises(TypeError, match="bytes"):
        reader.read()

    assert reader.is_failed is True


def test_receiver_exception() -> None:
    """Transport errors propagate and invalidate the reader."""
    reader = make_reader(
        ErrorReceiver(),
    )

    with pytest.raises(OSError, match="simulated"):
        reader.read()

    assert reader.is_failed is True


def test_reader_cannot_be_reused_after_success() -> None:
    """A completed reader cannot consume another response."""
    reader = make_reader(FakeReceiver(b"hello"))

    reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is False


def test_reader_cannot_be_reused_after_failure() -> None:
    """A failed reader cannot resume reading."""
    reader = make_reader(
        FakeReceiver(b""),
        content_length=5,
    )

    with pytest.raises(AuthorizationError):
        reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "chunk_size",
    [1, 2, 1024, 16384, 65536],
)
def test_valid_chunk_sizes(chunk_size: int) -> None:
    """All supported chunk sizes are accepted."""
    reader = make_reader(
        FakeReceiver(b"x"),
        content_length=1,
        chunk_size=chunk_size,
    )

    assert reader.read().content == b"x"


@pytest.mark.parametrize(
    "chunk_size",
    [0, -1, 65537, 1000000],
)
def test_invalid_chunk_sizes(chunk_size: int) -> None:
    """Zero, negative, and oversized read limits are rejected."""
    with pytest.raises(AuthorizationError, match="chunk_size"):
        make_reader(
            FakeReceiver(b"hello"),
            chunk_size=chunk_size,
        )


@pytest.mark.parametrize(
    "chunk_size",
    [True, False, 1.5, "1024", None],
)
def test_invalid_chunk_size_types(chunk_size: object) -> None:
    """Booleans and noninteger chunk sizes are rejected."""
    with pytest.raises(TypeError, match="chunk_size"):
        make_reader(
            FakeReceiver(b"hello"),
            chunk_size=chunk_size,  # type: ignore[arg-type]
        )


def test_invalid_receiver() -> None:
    """A receiver must expose a callable recv method."""
    with pytest.raises(TypeError, match="receiver"):
        make_reader(object())


def test_missing_content_length() -> None:
    """Ordinary responses require supported explicit framing."""
    with pytest.raises(AuthorizationError, match="Content-Length"):
        make_reader(
            FakeReceiver(b"hello"),
            content_length=None,
        )


@pytest.mark.parametrize(
    "status",
    [100, 101, 102, 103, 204, 304],
)
def test_bodyless_status_skips_recv(status: int) -> None:
    """Bodyless statuses require no response-body reads."""
    receiver = CountingReceiver()
    reader = make_reader(
        receiver,
        status=status,
        content_length=None,
    )

    result = reader.read()

    assert result.status_code == status
    assert result.is_empty is True
    assert receiver.calls == 0


def test_head_skips_recv() -> None:
    """HEAD does not consume body bytes even with a declared length."""
    receiver = CountingReceiver()
    reader = make_reader(
        receiver,
        method="HEAD",
        content_length=100,
    )

    result = reader.read()

    assert result.is_empty is True
    assert receiver.calls == 0


def test_head_preserves_unread_transport_bytes() -> None:
    """The reader never consumes bytes for HEAD responses."""
    receiver = FakeReceiver(b"unread")
    reader = make_reader(
        receiver,
        method="HEAD",
        content_length=6,
    )

    result = reader.read()

    assert result.is_empty is True
    assert receiver.remaining == b"unread"


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", ""],
)
def test_unauthorized_methods(method: str) -> None:
    """Request method authorization is checked before reading."""
    with pytest.raises(AuthorizationError, match="method"):
        make_reader(
            FakeReceiver(b"hello"),
            method=method,
        )


def test_policy_rejects_declared_length() -> None:
    """Oversized declarations fail before receiver access."""
    receiver = CountingReceiver()

    with pytest.raises(AuthorizationError, match="body"):
        make_reader(
            receiver,
            content_length=1025,
            policy=HTTPRequestPolicy(
                max_response_body_bytes=1024,
            ),
        )

    assert receiver.calls == 0


def test_policy_limit_exactly_matched() -> None:
    """A body at the policy maximum can be read successfully."""
    receiver = FakeReceiver(b"a" * 1024)
    reader = make_reader(
        receiver,
        content_length=1024,
        chunk_size=128,
        policy=HTTPRequestPolicy(
            max_response_body_bytes=1024,
        ),
    )

    result = reader.read()

    assert result.content_length == 1024
    assert receiver.requests == [128] * 8


def test_tampered_negative_length() -> None:
    """Malformed metadata cannot initialize the reader."""
    altered = replace(
        make_headers(),
        content_length=-1,
    )

    with pytest.raises(AuthorizationError, match="negative"):
        HTTPBodyReader(
            receiver=FakeReceiver(b""),
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_invalid_status() -> None:
    """Invalid status metadata is rejected before reading."""
    altered = replace(
        make_headers(),
        status_code=600,
    )

    with pytest.raises(AuthorizationError, match="status"):
        HTTPBodyReader(
            receiver=FakeReceiver(b""),
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_tampered_content_length_type() -> None:
    """Boolean Content-Length values are rejected."""
    altered = replace(
        make_headers(),
        content_length=True,
    )

    with pytest.raises(TypeError, match="Content-Length"):
        HTTPBodyReader(
            receiver=FakeReceiver(b""),
            headers=altered,
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_headers_type() -> None:
    """The reader requires validated HTTP response headers."""
    with pytest.raises(TypeError, match="headers"):
        HTTPBodyReader(
            receiver=FakeReceiver(b""),
            headers=None,  # type: ignore[arg-type]
            request_method="GET",
            policy=HTTPRequestPolicy(),
        )


def test_invalid_policy_type() -> None:
    """The reader requires a valid request policy."""
    with pytest.raises(TypeError, match="policy"):
        HTTPBodyReader(
            receiver=FakeReceiver(b""),
            headers=make_headers(),
            request_method="GET",
            policy=None,  # type: ignore[arg-type]
        )


def test_no_network_side_effects() -> None:
    """The reader uses only the supplied in-memory receiver."""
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
            FakeReceiver(b"hello"),
            chunk_size=2,
        )
        result = reader.read()

    assert result.content == b"hello"
    lookup.assert_not_called()
    connection.assert_not_called()


def test_receiver_not_called_during_initialization() -> None:
    """Constructing a reader never consumes transport bytes."""
    receiver = CountingReceiver()

    make_reader(receiver)

    assert receiver.calls == 0


def test_receiver_callback_is_not_required() -> None:
    """The receiver contract requires recv, not a callback."""
    receiver = FakeReceiver(b"hello")

    assert callable(receiver.recv)


def test_read_returns_validated_body() -> None:
    """Successful reading returns immutable response-body metadata."""
    reader = make_reader(FakeReceiver(b"hello"))

    result = reader.read()

    assert result.status_code == 200
    assert result.content == b"hello"
    assert result.content_length == 5


def test_receiver_contract_is_synchronous() -> None:
    """A normal synchronous receiver is sufficient for reading."""
    receiver = FakeReceiver(b"hello")
    reader = make_reader(receiver)

    operation: Callable[[], object] = reader.read
    result = operation()

    assert result is not None
