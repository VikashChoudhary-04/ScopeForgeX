
"""Bounded HTTP/1.1 response reading from an injected receiver.

This module combines the existing strict header reader and bounded
body accumulator into a single response-reading operation.

It validates body bytes received alongside the headers before
requesting additional bytes from the receiver.

Only explicit Content-Length framing is supported for ordinary
responses. Chunked and connection-close framing are unsupported.

This module does not create sockets, resolve DNS, perform TLS
negotiation, send requests, or initiate network connections.
"""

from dataclasses import dataclass
from typing import Protocol

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_body_accumulator import HTTPBodyAccumulator
from scopeforgex.http_header_reader import HTTPHeaderReader
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_body import HTTPResponseBody
from scopeforgex.http_response_headers import HTTPResponseHeaders


class HTTPResponseReceiver(Protocol):
    """Interface for receiving bytes from an existing stream."""

    def recv(self, max_bytes: int) -> bytes:
        """Return at most max_bytes bytes, or empty bytes at EOF."""
        ...


@dataclass(frozen=True, slots=True)
class HTTPReadResponse:
    """Validated response metadata and complete body."""

    headers: HTTPResponseHeaders
    body: HTTPResponseBody
    header_bytes: int


class HTTPResponseReader:
    """Read one bounded HTTP/1.1 response from an injected receiver."""

    def __init__(
        self,
        *,
        receiver: HTTPResponseReceiver,
        request_method: str,
        policy: HTTPRequestPolicy,
        header_chunk_size: int = 4096,
        body_chunk_size: int = 16384,
    ) -> None:
        """Configure a single-use reader without receiving data."""
        if not callable(getattr(receiver, "recv", None)):
            raise TypeError(
                "receiver must implement recv"
            )

        if not isinstance(policy, HTTPRequestPolicy):
            raise TypeError(
                "policy must be an HTTPRequestPolicy"
            )

        policy.require_method(request_method)

        if type(body_chunk_size) is not int:
            raise TypeError(
                "body_chunk_size must be an integer"
            )

        if not 1 <= body_chunk_size <= 65536:
            raise AuthorizationError(
                "body_chunk_size must be between 1 and 65536"
            )

        self._header_reader = HTTPHeaderReader(
            receiver=receiver,
            policy=policy,
            chunk_size=header_chunk_size,
        )

        self._receiver = receiver
        self._request_method = request_method
        self._policy = policy
        self._body_chunk_size = body_chunk_size

        self._started = False
        self._failed = False

    @property
    def is_started(self) -> bool:
        """Return whether response reading has been attempted."""
        return self._started

    @property
    def is_failed(self) -> bool:
        """Return whether the response-reading attempt failed."""
        return self._failed

    def read(self) -> HTTPReadResponse:
        """Read and validate one complete HTTP/1.1 response.

        Body bytes already received with the headers are checked
        before any additional receive operations.

        The reader does not attempt to inspect unread bytes beyond
        the declared response boundary. Connection reuse and
        unexpected trailing data require separate transport policy.
        """
        if self._started:
            raise AuthorizationError(
                "HTTP response reader cannot be reused"
            )

        self._started = True

        try:
            return self._read_once()
        except Exception:
            self._failed = True
            raise

    def _read_once(self) -> HTTPReadResponse:
        """Combine header reading with bounded body accumulation."""
        header_result = self._header_reader.read()

        headers = header_result.headers

        accumulator = HTTPBodyAccumulator(
            headers=headers,
            request_method=self._request_method,
            policy=self._policy,
        )

        status_code = headers.status_code

        body_forbidden = (
            self._request_method == "HEAD"
            or 100 <= status_code < 200
            or status_code in (204, 304)
        )

        expected_length = (
            0
            if body_forbidden
            else headers.content_length
        )

        if expected_length is None:
            raise AuthorizationError(
                "HTTP response requires explicit Content-Length"
            )

        # The header reader may already have received body bytes.
        # These must count toward the body limit and framing boundary.
        accumulator.append(header_result.buffered_body)

        received = accumulator.received_bytes

        if received > expected_length:
            raise AuthorizationError(
                "HTTP response exceeds declared body length"
            )

        remaining = expected_length - received

        while remaining > 0:
            requested = min(
                remaining,
                self._body_chunk_size,
            )

            chunk = self._receiver.recv(requested)

            if not isinstance(chunk, bytes):
                raise TypeError(
                    "HTTP response receiver must return bytes"
                )

            if len(chunk) > requested:
                raise AuthorizationError(
                    "HTTP response receiver exceeded requested byte count"
                )

            if not chunk:
                raise AuthorizationError(
                    "HTTP response body ended before Content-Length"
                )

            accumulator.append(chunk)
            remaining -= len(chunk)

        validated_body = accumulator.finish()

        return HTTPReadResponse(
            headers=headers,
            body=validated_body,
            header_bytes=header_result.header_bytes,
        )
