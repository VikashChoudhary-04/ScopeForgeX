
"""Authorization policy for HTTP redirect destinations.

Redirect references are resolved against an authorized source URL.
Every resulting destination is independently checked against
hostname and TCP port authorization.

This module performs no DNS resolution or network I/O.
"""

from urllib.parse import urljoin

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_url_policy import (
    HTTPDestination,
    authorize_http_url,
)
from scopeforgex.port_policy import TCPPortPolicy


def authorize_http_redirect(
    source_url: str,
    location: str,
    authorization: AssessmentAuthorization,
    port_policy: TCPPortPolicy,
) -> HTTPDestination:
    """Resolve and authorize one HTTP redirect destination.

    The source URL must itself be authorized. Relative redirects
    are resolved against that URL, and the resulting destination
    must pass the same hostname and port checks.

    This does not authorize DNS results or open a connection.
    """
    if not isinstance(source_url, str):
        raise TypeError("source_url must be a string")

    if not isinstance(location, str):
        raise TypeError("location must be a string")

    if not location or location != location.strip():
        raise AuthorizationError(
            "redirect location must be nonempty and trimmed"
        )

    if any(
        character.isspace() or ord(character) < 32
        for character in location
    ):
        raise AuthorizationError(
            "redirect location contains whitespace or control characters"
        )

    source = authorize_http_url(
        source_url,
        authorization,
        port_policy,
    )

    # Reconstruct the source from validated components rather than
    # trusting the original authority string for redirect resolution.
    hostname = source.hostname

    if ":" in hostname:
        hostname = f"[{hostname}]"

    source_authority = f"{hostname}:{source.port}"

    normalized_source = (
        f"{source.scheme}://{source_authority}"
        f"{source.path_and_query}"
    )

    try:
        destination_url = urljoin(
            normalized_source,
            location,
        )
    except ValueError as exc:
        raise AuthorizationError(
            "invalid HTTP redirect location"
        ) from exc

    return authorize_http_url(
        destination_url,
        authorization,
        port_policy,
    )
