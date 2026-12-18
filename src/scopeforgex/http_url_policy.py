
"""HTTP destination URL validation for authorized assessments.

This module parses and authorizes HTTP/HTTPS destinations without
DNS resolution, redirects, or network I/O.

Every redirect destination must be validated independently.
Hostname authorization alone does not authorize resolved IPs.
"""

from dataclasses import dataclass
from urllib.parse import urlsplit

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.port_policy import TCPPortPolicy


@dataclass(frozen=True, slots=True)
class HTTPDestination:
    """A validated HTTP destination, not a network authorization token."""

    scheme: str
    hostname: str
    port: int
    path_and_query: str


def authorize_http_url(
    url: str,
    authorization: AssessmentAuthorization,
    port_policy: TCPPortPolicy,
) -> HTTPDestination:
    """Validate an HTTP URL against declared hostname and port scope.

    This does not resolve the hostname or establish a connection.
    Execution must separately authorize the selected destination IP.
    """
    if not isinstance(url, str):
        raise TypeError("url must be a string")

    if not url or url != url.strip():
        raise AuthorizationError("URL must be nonempty and trimmed")

    if any(character.isspace() or ord(character) < 32 for character in url):
        raise AuthorizationError("URL contains whitespace or control characters")

    if not isinstance(authorization, AssessmentAuthorization):
        raise TypeError(
            "authorization must be an AssessmentAuthorization"
        )

    if not isinstance(port_policy, TCPPortPolicy):
        raise TypeError("port_policy must be a TCPPortPolicy")

    if not authorization.acknowledged:
        raise AuthorizationError(
            "explicit authorization acknowledgement is required"
        )

    try:
        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            raise AuthorizationError(
                "only HTTP and HTTPS URLs are supported"
            )

        if not parsed.netloc or parsed.hostname is None:
            raise AuthorizationError("URL must contain a hostname")

        if parsed.username is not None or parsed.password is not None:
            raise AuthorizationError(
                "URL-embedded credentials are not permitted"
            )

        if parsed.fragment:
            raise AuthorizationError(
                "URL fragments are not permitted"
            )

        hostname = parsed.hostname

        if not hostname.isascii():
            raise AuthorizationError(
                "URL hostname must contain only ASCII characters"
            )

        if "%" in hostname:
            raise AuthorizationError(
                "percent-encoded hostnames are not permitted"
            )

        if not authorization.permits(hostname):
            raise AuthorizationError(
                "HTTP destination hostname is outside authorized scope"
            )

        port = parsed.port

        if port is None:
            port = 443 if parsed.scheme == "https" else 80

    except ValueError as exc:
        raise AuthorizationError(
            "invalid HTTP destination URL"
        ) from exc

    port_policy.require(port)

    path = parsed.path or "/"

    if parsed.query:
        path_and_query = f"{path}?{parsed.query}"
    else:
        path_and_query = path

    return HTTPDestination(
        scheme=parsed.scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
    )
