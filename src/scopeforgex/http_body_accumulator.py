
"""Bounded, offline accumulation of HTTP response-body chunks.

This module accumulates already-supplied byte chunks while enforcing
an explicit HTTP response-body size limit before storing each chunk.

It does not read sockets, allocate buffers from declared lengths,
perform DNS resolution, or initiate network operations.

The caller must enforce limits while receiving network data and must
not pass unbounded chunks into this component.
"""

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_body import (
    HTTPResponseBody,
    validate_http_response_body,
)
from scopeforgex.http_response_headers import HTTPResponseHeaders


class HTTPBodyAccumulator:
    """Accumulate bounded response bytes before final validation."""

    def __init__(
        self,
        *,
        headers: HTTPResponseHeaders,
        request_method: str,
        policy: HTTPRequestPolicy,
    ) -> None:
        """Validate the response framing and initialize an empty buffer."""
        if not isinstance(headers, HTTPResponseHeaders):
            raise TypeError(
                "headers must be an HTTPResponseHeaders"
            )

        if not isinstance(policy, HTTPRequestPolicy):
            raise TypeError(
                "policy must be an HTTPRequestPolicy"
            )

        policy.require_method(request_method)

        status_code = headers.status_code

        if type(status_code) is not int:
            raise TypeError(
                "response status code must be an integer"
            )

        if not 100 <= status_code <= 599:
            raise AuthorizationError(
                "invalid HTTP response status code"
            )

        declared_length = headers.content_length

        if declared_length is not None:
            if type(declared_length) is not int:
                raise TypeError(
                    "Content-Length must be an integer"
                )

            if declared_length < 0:
                raise AuthorizationError(
                    "negative HTTP Content-Length"
                )

            policy.require_response_body_size(declared_length)

        bodyless_status = (
            100 <= status_code < 200
            or status_code in (204, 304)
        )

        self._body_forbidden = (
            request_method == "HEAD" or bodyless_status
        )

        if bodyless_status and declared_length not in (None, 0):
            raise AuthorizationError(
                "bodyless HTTP status has nonzero Content-Length"
            )

        if not self._body_forbidden and declared_length is None:
            raise AuthorizationError(
                "HTTP response requires explicit Content-Length"
            )

        self._headers = headers
        self._request_method = request_method
        self._policy = policy
        self._declared_length = declared_length
        self._buffer = bytearray()
        self._finished = False
        self._failed = False

    @property
    def received_bytes(self) -> int:
        """Return the number of bytes accepted into the buffer."""
        return len(self._buffer)

    @property
    def is_finished(self) -> bool:
        """Return whether final validation has completed."""
        return self._finished

    @property
    def is_failed(self) -> bool:
        """Return whether a previous operation invalidated this reader."""
        return self._failed

    def append(self, chunk: bytes) -> None:
        """Append one chunk after checking all applicable limits.

        Any rejected append permanently invalidates the accumulator.
        This prevents continuing after an oversized or malformed
        response has been observed.
        """
        if self._finished:
            raise AuthorizationError(
                "HTTP response body is already finalized"
            )

        if self._failed:
            raise AuthorizationError(
                "HTTP response body accumulator has failed"
            )

        try:
            self._append_checked(chunk)
        except (AuthorizationError, TypeError):
            self._failed = True
            self._buffer.clear()
            raise

    def _append_checked(self, chunk: bytes) -> None:
        """Validate a chunk before extending the internal buffer."""
        if not isinstance(chunk, bytes):
            raise TypeError(
                "HTTP response chunk must be bytes"
            )

        if self._body_forbidden and chunk:
            raise AuthorizationError(
                "HTTP response must not contain a body"
            )

        next_size = len(self._buffer) + len(chunk)

        self._policy.require_response_body_size(next_size)

        if (
            self._declared_length is not None
            and not self._body_forbidden
            and next_size > self._declared_length
        ):
            raise AuthorizationError(
                "HTTP response exceeds declared Content-Length"
            )

        self._buffer.extend(chunk)

    def finish(self) -> HTTPResponseBody:
        """Finalize the response using the complete-body validator.

        Finalization checks for truncated responses as well as all
        method, status, framing, and size restrictions.
        """
        if self._finished:
            raise AuthorizationError(
                "HTTP response body is already finalized"
            )

        if self._failed:
            raise AuthorizationError(
                "HTTP response body accumulator has failed"
            )

        try:
            result = validate_http_response_body(
                headers=self._headers,
                body=bytes(self._buffer),
                request_method=self._request_method,
                policy=self._policy,
            )
        except (AuthorizationError, TypeError):
            self._failed = True
            self._buffer.clear()
            raise

        self._finished = True
        self._buffer.clear()

        return result
