
"""Bounded HTTP/1.1 response-header reading from an injected receiver.

This module reads a response-header section until the first CRLFCRLF
separator, then validates it using the existing strict header parser.

Bytes received after that separator are preserved as body-prefix
bytes for a future transport integration.

It does not create sockets, resolve DNS, perform TLS negotiation,
or initiate network connections.
"""

from dataclasses import dataclass
from typing import Protocol

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_headers import (
    HTTPResponseHeaders,
    parse_http_response_headers,
)


class HTTPHeaderReceiver(Protocol):
    """Interface for receiving bounded bytes from an existing stream."""

    def recv(self, max_bytes: int) -> bytes:
        """Return at most max_bytes bytes, or empty bytes at EOF."""
        ...


@dataclass(frozen=True, slots=True)
class HTTPHeaderReadResult:
    """Validated headers and bytes already received after them."""

    headers: HTTPResponseHeaders
    buffered_body: bytes
    header_bytes: int


class HTTPHeaderReader:
    """Read and validate one bounded HTTP/1.1 header section."""

    def __init__(
        self,
        *,
        receiver: HTTPHeaderReceiver,
        policy: HTTPRequestPolicy,
        chunk_size: int = 4096,
    ) -> None:
        """Configure reading without accessing the receiver."""
        if not callable(getattr(receiver, "recv", None)):
            raise TypeError(
                "receiver must implement recv"
            )

        if not isinstance(policy, HTTPRequestPolicy):
            raise TypeError(
                "policy must be an HTTPRequestPolicy"
            )

        if type(chunk_size) is not int:
            raise TypeError(
                "chunk_size must be an integer"
            )

        if not 1 <= chunk_size <= 65536:
            raise AuthorizationError(
                "chunk_size must be between 1 and 65536"
            )

        self._receiver = receiver
        self._policy = policy
        self._chunk_size = chunk_size
        self._started = False
        self._failed = False

    @property
    def is_started(self) -> bool:
        """Return whether header reading has been attempted."""
        return self._started

    @property
    def is_failed(self) -> bool:
        """Return whether header reading failed."""
        return self._failed

    def read(self) -> HTTPHeaderReadResult:
        """Read one complete header section with bounded requests.

        The first CRLFCRLF sequence terminates the header section.
        Any additional bytes in the final received chunk are returned
        separately, without being parsed as headers.

        A receiver that returns more bytes than requested violates
        the receiver contract and causes rejection.
        """
        if self._started:
            raise AuthorizationError(
                "HTTP header reader cannot be reused"
            )

        self._started = True

        try:
            return self._read_once()
        except Exception:
            self._failed = True
            raise

    def _read_once(self) -> HTTPHeaderReadResult:
        """Accumulate header bytes until the first terminator."""
        buffer = bytearray()
        terminator = b"\r\n\r\n"

        while True:
            separator_index = buffer.find(terminator)

            if separator_index != -1:
                header_end = separator_index + len(terminator)

                self._policy.require_response_header_size(
                    header_end
                )

                header_data = bytes(buffer[:header_end])
                buffered_body = bytes(buffer[header_end:])

                parsed = parse_http_response_headers(
                    header_data,
                    self._policy,
                )

                return HTTPHeaderReadResult(
                    headers=parsed,
                    buffered_body=buffered_body,
                    header_bytes=header_end,
                )

            # A header terminator may be split across reads.
            # Only the final three bytes could be part of an
            # incomplete CRLFCRLF sequence.
            if len(buffer) > (
                self._policy.max_response_header_bytes + 3
            ):
                raise AuthorizationError(
                    "HTTP response headers exceed size limit"
                )

            requested = min(
                self._chunk_size,
                self._policy.max_response_header_bytes
                + 4
                - len(buffer),
            )

            if requested <= 0:
                raise AuthorizationError(
                    "HTTP response headers exceed size limit"
                )

            chunk = self._receiver.recv(requested)

            if not isinstance(chunk, bytes):
                raise TypeError(
                    "HTTP header receiver must return bytes"
                )

            if len(chunk) > requested:
                raise AuthorizationError(
                    "HTTP header receiver exceeded requested byte count"
                )

            if not chunk:
                raise AuthorizationError(
                    "HTTP response headers ended before terminator"
                )

            buffer.extend(chunk)
