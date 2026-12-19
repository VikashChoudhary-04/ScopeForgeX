
"""Offline regression tests for bounded HTTP response-header reading."""

from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_header_reader import (
    HTTPHeaderReader,
    HTTPHeaderReadResult,
)
from scopeforgex.http_request_policy import HTTPRequestPolicy


class FakeReceiver:
    """In-memory receiver respecting the requested byte count."""

    def __init__(self, data: bytes) -> None:
        self.remaining = data
        self.requests: list[int] = []

    def recv(self, max_bytes: int) -> bytes:
        self.requests.append(max_bytes)
        chunk = self.remaining[:max_bytes]
        self.remaining = self.remaining[max_bytes:]
        return chunk


class FragmentedReceiver:
    """Deliver at most fragment_size bytes per receive."""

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
    """Deliberately violate the bounded receiver contract."""

    def recv(self, max_bytes: int) -> bytes:
        return b"x" * (max_bytes + 1)


class InvalidTypeReceiver:
    """Return an invalid value from recv."""

    def recv(self, max_bytes: int) -> str:
        return "invalid"


class ErrorReceiver:
    """Simulate a transport-level read failure."""

    def recv(self, max_bytes: int) -> bytes:
        raise OSError("simulated receive failure")


class CountingReceiver:
    """Count receive calls without providing data."""

    def __init__(self) -> None:
        self.calls = 0

    def recv(self, max_bytes: int) -> bytes:
        self.calls += 1
        return b""


def make_reader(
    receiver: object,
    *,
    chunk_size: int = 4096,
    policy: HTTPRequestPolicy | None = None,
) -> HTTPHeaderReader:
    """Create a header reader with an injected receiver."""
    return HTTPHeaderReader(
        receiver=receiver,  # type: ignore[arg-type]
        policy=policy if policy is not None else HTTPRequestPolicy(),
        chunk_size=chunk_size,
    )


def test_initial_state() -> None:
    """Construction must not consume transport bytes."""
    receiver = CountingReceiver()
    reader = make_reader(receiver)

    assert reader.is_started is False
    assert reader.is_failed is False
    assert receiver.calls == 0


def test_minimal_response() -> None:
    """Read and parse a minimal HTTP/1.1 response."""
    data = b"HTTP/1.1 200 OK\r\n\r\n"
    receiver = FakeReceiver(data)

    result = make_reader(receiver).read()

    assert isinstance(result, HTTPHeaderReadResult)
    assert result.headers.status_code == 200
    assert result.headers.reason_phrase == "OK"
    assert result.header_bytes == len(data)
    assert result.buffered_body == b""


def test_multiple_response_headers() -> None:
    """Distinct headers are parsed and retained."""
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 5\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )

    result = make_reader(FakeReceiver(data)).read()

    assert result.headers.get("content-type") == "text/plain"
    assert result.headers.content_length == 5
    assert result.headers.connection_close is True


def test_headers_split_across_reads() -> None:
    """Header fields may arrive in separate receive calls."""
    data = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 5\r\n"
        b"\r\n"
    )
    receiver = FakeReceiver(data)

    result = make_reader(
        receiver,
        chunk_size=3,
    ).read()

    assert result.header_bytes == len(data)
    assert result.headers.content_length == 5
    assert all(size <= 3 for size in receiver.requests)


@pytest.mark.parametrize("fragment_size", [1, 2, 3, 5, 7])
def test_fragmented_terminator(fragment_size: int) -> None:
    """The CRLFCRLF terminator can span multiple reads."""
    data = b"HTTP/1.1 200 OK\r\n\r\n"
    receiver = FragmentedReceiver(data, fragment_size)

    result = make_reader(
        receiver,
        chunk_size=16,
    ).read()

    assert result.header_bytes == len(data)
    assert result.headers.status_code == 200


def test_body_bytes_in_same_receive() -> None:
    """Bytes following the terminator are preserved separately."""
    header = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: 5\r\n"
        b"\r\n"
    )
    receiver = FakeReceiver(header + b"hello")

    result = make_reader(receiver).read()

    assert result.header_bytes == len(header)
    assert result.buffered_body == b"hello"
    assert result.headers.content_length == 5


def test_binary_body_prefix_preserved() -> None:
    """The reader does not decode or modify body-prefix bytes."""
    header = b"HTTP/1.1 200 OK\r\n\r\n"
    body = b"\x00\xff\r\n\r\n"

    result = make_reader(FakeReceiver(header + body)).read()

    assert result.buffered_body == body
    assert result.header_bytes == len(header)


def test_first_terminator_separates_headers() -> None:
    """Later terminators belong to the buffered body."""
    header = b"HTTP/1.1 200 OK\r\n\r\n"
    body = b"first\r\n\r\nsecond"

    result = make_reader(FakeReceiver(header + body)).read()

    assert result.header_bytes == len(header)
    assert result.buffered_body == body


def test_reader_can_leave_unread_bytes() -> None:
    """A small receive size may leave body bytes in the receiver."""
    header = b"HTTP/1.1 200 OK\r\n\r\n"
    receiver = FakeReceiver(header + b"hello")

    result = make_reader(
        receiver,
        chunk_size=1,
    ).read()

    assert result.buffered_body == b""
    assert receiver.remaining == b"hello"


def test_empty_receiver() -> None:
    """EOF before the header terminator is rejected."""
    reader = make_reader(FakeReceiver(b""))

    with pytest.raises(AuthorizationError, match="terminator"):
        reader.read()

    assert reader.is_started is True
    assert reader.is_failed is True


def test_truncated_headers() -> None:
    """Incomplete header sections cannot be accepted."""
    reader = make_reader(
        FakeReceiver(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n")
    )

    with pytest.raises(AuthorizationError, match="terminator"):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.0 200 OK\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 ABC OK\r\n\r\n",
        b"HTTP/1.1 600 Invalid\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nInvalidHeader\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    ],
)
def test_malformed_responses_rejected(data: bytes) -> None:
    """The strict parser validates the completed header section."""
    reader = make_reader(FakeReceiver(data))

    with pytest.raises(AuthorizationError):
        reader.read()

    assert reader.is_failed is True


def test_header_size_at_policy_limit() -> None:
    """A header section exactly at the limit is accepted."""
    prefix = b"HTTP/1.1 200 OK\r\nX-Pad: "
    suffix = b"\r\n\r\n"
    padding = b"a" * (1024 - len(prefix) - len(suffix))
    data = prefix + padding + suffix

    assert len(data) == 1024

    result = make_reader(
        FakeReceiver(data),
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    ).read()

    assert result.header_bytes == 1024


def test_header_size_above_policy_limit() -> None:
    """A completed oversized header section is rejected."""
    prefix = b"HTTP/1.1 200 OK\r\nX-Pad: "
    suffix = b"\r\n\r\n"
    padding = b"a" * (1025 - len(prefix) - len(suffix))
    data = prefix + padding + suffix

    reader = make_reader(
        FakeReceiver(data),
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    )

    with pytest.raises(AuthorizationError):
        reader.read()

    assert reader.is_failed is True


def test_unterminated_oversized_headers() -> None:
    """An unbounded header stream cannot grow indefinitely."""
    data = b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 5000

    reader = make_reader(
        FakeReceiver(data),
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    )

    with pytest.raises(AuthorizationError, match="size limit"):
        reader.read()

    assert reader.is_failed is True


def test_body_prefix_does_not_count_as_header_bytes() -> None:
    """The header limit applies to the section before the terminator."""
    header = b"HTTP/1.1 200 OK\r\n\r\n"
    body = b"x" * 100

    result = make_reader(
        FakeReceiver(header + body),
        policy=HTTPRequestPolicy(
            max_response_header_bytes=1024,
        ),
    ).read()

    assert result.header_bytes == len(header)
    assert result.buffered_body == body


def test_receiver_returns_too_many_bytes() -> None:
    """A receiver must honor the requested maximum."""
    reader = make_reader(
        OversizedReceiver(),
        chunk_size=8,
    )

    with pytest.raises(AuthorizationError, match="exceeded"):
        reader.read()

    assert reader.is_failed is True


def test_receiver_returns_invalid_type() -> None:
    """A receiver must return bytes, not text."""
    reader = make_reader(InvalidTypeReceiver())

    with pytest.raises(TypeError, match="bytes"):
        reader.read()

    assert reader.is_failed is True


def test_receiver_exception() -> None:
    """Transport exceptions propagate and invalidate the reader."""
    reader = make_reader(ErrorReceiver())

    with pytest.raises(OSError, match="simulated"):
        reader.read()

    assert reader.is_failed is True


def test_reader_cannot_be_reused_after_success() -> None:
    """Successful header reading is a single-use operation."""
    reader = make_reader(
        FakeReceiver(b"HTTP/1.1 200 OK\r\n\r\n")
    )

    reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is False


def test_reader_cannot_be_reused_after_failure() -> None:
    """A failed reader cannot restart."""
    reader = make_reader(FakeReceiver(b""))

    with pytest.raises(AuthorizationError):
        reader.read()

    with pytest.raises(AuthorizationError, match="reused"):
        reader.read()

    assert reader.is_failed is True


@pytest.mark.parametrize(
    "chunk_size",
    [1, 2, 1024, 4096, 16384, 65536],
)
def test_valid_chunk_sizes(chunk_size: int) -> None:
    """Supported chunk sizes permit header reading."""
    reader = make_reader(
        FakeReceiver(b"HTTP/1.1 200 OK\r\n\r\n"),
        chunk_size=chunk_size,
    )

    assert reader.read().headers.status_code == 200


@pytest.mark.parametrize(
    "chunk_size",
    [0, -1, 65537, 1000000],
)
def test_invalid_chunk_sizes(chunk_size: int) -> None:
    """Out-of-range receive sizes are rejected."""
    with pytest.raises(AuthorizationError, match="chunk_size"):
        make_reader(
            FakeReceiver(b""),
            chunk_size=chunk_size,
        )


@pytest.mark.parametrize(
    "chunk_size",
    [True, False, 1.5, "4096", None],
)
def test_invalid_chunk_size_types(chunk_size: object) -> None:
    """Only actual integers may configure receive size."""
    with pytest.raises(TypeError, match="chunk_size"):
        make_reader(
            FakeReceiver(b""),
            chunk_size=chunk_size,  # type: ignore[arg-type]
        )


def test_invalid_receiver() -> None:
    """The receiver must expose a callable recv method."""
    with pytest.raises(TypeError, match="receiver"):
        make_reader(object())


def test_invalid_policy() -> None:
    """A valid HTTP request policy is required."""
    with pytest.raises(TypeError, match="policy"):
        HTTPHeaderReader(
            receiver=FakeReceiver(b""),
            policy=None,  # type: ignore[arg-type]
        )


def test_result_is_immutable() -> None:
    """The returned metadata cannot be reassigned."""
    reader = make_reader(
        FakeReceiver(b"HTTP/1.1 200 OK\r\n\r\n")
    )
    result = reader.read()

    with pytest.raises(FrozenInstanceError):
        result.header_bytes = 0  # type: ignore[misc]


def test_no_network_side_effects() -> None:
    """Header reading uses only the injected in-memory receiver."""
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
            FakeReceiver(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: 5\r\n"
                b"\r\nhello"
            )
        )
        result = reader.read()

    assert result.headers.content_length == 5
    assert result.buffered_body == b"hello"
    lookup.assert_not_called()
    connection.assert_not_called()
