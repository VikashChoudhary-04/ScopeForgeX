
"""Validate bounded HTTP response bodies without network operations.

This module checks already-buffered response bytes against validated
HTTP response headers and an explicit request policy.

It does not read sockets, decompress content, stream responses,
follow redirects, or authorize network destinations.

Responses without an explicit supported framing boundary are
rejected rather than interpreted using connection termination.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_response_headers import HTTPResponseHeaders


@dataclass(frozen=True, slots=True)
class HTTPResponseBody:
    """Immutable response-body bytes paired with validated metadata."""

    status_code: int
    content: bytes
    content_length: int

    @property
    def is_empty(self) -> bool:
        """Return whether the validated response body is empty."""
        return not self.content


def validate_http_response_body(
    *,
    headers: HTTPResponseHeaders,
    body: bytes,
    request_method: str,
    policy: HTTPRequestPolicy,
) -> HTTPResponseBody:
    """Validate a complete, already-buffered HTTP response body.

    HEAD requests and bodyless status codes must not contain body
    bytes. For ordinary responses, Content-Length must be present
    and must exactly match the supplied body length.

    The configured body-size limit applies to every response.
    No network or filesystem operations are performed.
    """
    if not isinstance(headers, HTTPResponseHeaders):
        raise TypeError(
            "headers must be an HTTPResponseHeaders"
        )

    if not isinstance(body, bytes):
        raise TypeError("body must be bytes")

    if not isinstance(policy, HTTPRequestPolicy):
        raise TypeError(
            "policy must be an HTTPRequestPolicy"
        )

    policy.require_method(request_method)

    policy.require_response_body_size(len(body))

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

    if request_method == "HEAD" or bodyless_status:
        if body:
            raise AuthorizationError(
                "HTTP response must not contain a body"
            )

        if bodyless_status and declared_length not in (None, 0):
            raise AuthorizationError(
                "bodyless HTTP status has nonzero Content-Length"
            )

        return HTTPResponseBody(
            status_code=status_code,
            content=b"",
            content_length=0,
        )

    if declared_length is None:
        raise AuthorizationError(
            "HTTP response requires explicit Content-Length"
        )

    if len(body) != declared_length:
        raise AuthorizationError(
            "HTTP response body length does not match Content-Length"
        )

    return HTTPResponseBody(
        status_code=status_code,
        content=body,
        content_length=len(body),
    )
