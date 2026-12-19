
"""Bounded reading of HTTP response bodies from an injected receiver.

This module never creates or connects sockets. A caller supplies an
already-established receiver implementing recv(max_bytes).

Only explicit Content-Length framing is supported for ordinary
responses. The reader never requests more bytes than remain in the
declared body and never requests more than its configured chunk size.

Connection establishment, TLS verification, socket timeouts, and
HTTP response-header reading are separate responsibilities.
"""

from typing import Protocol

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_body_accumulator import HTTPBodyAccumulator
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_body import HTTPResponseBody
from scopeforgex.http_response_headers import HTTPResponseHeaders


class HTTPBodyReceiver(Protocol):
    """Interface for receiving bounded bytes from an existing stream."""

    def recv(self, max_bytes: int) -> bytes:
        """Return at most max_bytes bytes, or empty bytes at EOF."""
        ...


class HTTPBodyReader:
    """Read one explicitly framed HTTP response body."""

    def __init__(
        self,
        *,
        receiver: HTTPBodyReceiver,
        headers: HTTPResponseHeaders,
        request_method: str,
        policy: HTTPRequestPolicy,
        chunk_size: int = 16384,
    ) -> None:
        """Configure bounded reads without accessing the receiver."""
        if not callable(getattr(receiver, "recv", None)):
            raise TypeError(
                "receiver must implement recv"
            )

        if type(chunk_size) is not int:
            raise TypeError(
                "chunk_size must be an integer"
            )

        if not 1 <= chunk_size <= 65536:
            raise AuthorizationError(
                "chunk_size must be between 1 and 65536"
            )

        self._accumulator = HTTPBodyAccumulator(
            headers=headers,
            request_method=request_method,
            policy=policy,
        )

        self._receiver = receiver
        self._chunk_size = chunk_size

        status_code = headers.status_code

        self._body_forbidden = (
            request_method == "HEAD"
            or 100 <= status_code < 200
            or status_code in (204, 304)
        )

        self._expected_length = (
            0
            if self._body_forbidden
            else headers.content_length
        )

        self._started = False
        self._failed = False

    @property
    def is_started(self) -> bool:
        """Return whether body reading has been attempted."""
        return self._started

    @property
    def is_failed(self) -> bool:
        """Return whether body reading failed."""
        return self._failed

    @property
    def received_bytes(self) -> int:
        """Return the number of bytes currently buffered."""
        return self._accumulator.received_bytes

    def read(self) -> HTTPResponseBody:
        """Read and validate exactly the declared response-body length.

        The receiver must obey recv(max_bytes). If it returns more
        bytes than requested, the response is rejected.

        An empty recv result before the declared length is reached
        indicates a truncated response.

        The reader deliberately does not consume extra bytes after
        the declared body. It therefore cannot establish whether
        additional bytes are waiting on the underlying stream.
        """
        if self._started:
            raise AuthorizationError(
                "HTTP response body reader cannot be reused"
            )

        self._started = True

        try:
            return self._read_once()
        except Exception:
            self._failed = True
            raise

    def _read_once(self) -> HTTPResponseBody:
        """Perform bounded reads and finalize accumulated content."""
        if self._expected_length is None:
            raise AuthorizationError(
                "HTTP response requires explicit Content-Length"
            )

        remaining = self._expected_length

        while remaining > 0:
            requested = min(
                remaining,
                self._chunk_size,
            )

            chunk = self._receiver.recv(requested)

            if not isinstance(chunk, bytes):
                raise TypeError(
                    "HTTP receiver must return bytes"
                )

            if len(chunk) > requested:
                raise AuthorizationError(
                    "HTTP receiver exceeded requested byte count"
                )

            if not chunk:
                raise AuthorizationError(
                    "HTTP response body ended before Content-Length"
                )

            self._accumulator.append(chunk)
            remaining -= len(chunk)

        return self._accumulator.finish()
