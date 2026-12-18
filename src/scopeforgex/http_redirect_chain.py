
"""Offline authorization and limits for HTTP redirect chains.

Every redirect destination is independently validated. Redirect
chains have an explicit maximum hop count and reject repeated
destinations.

This module performs no DNS resolution or network I/O.
"""

from dataclasses import dataclass
from typing import Final

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.http_redirect_policy import authorize_http_redirect
from scopeforgex.http_url_policy import (
    HTTPDestination,
    authorize_http_url,
)
from scopeforgex.port_policy import TCPPortPolicy


_DEFAULT_MAX_REDIRECTS: Final[int] = 5
_MAX_REDIRECT_LIMIT: Final[int] = 20


@dataclass(frozen=True, slots=True)
class HTTPRedirectChain:
    """An immutable, authorized sequence of HTTP destinations."""

    authorization: AssessmentAuthorization
    port_policy: TCPPortPolicy
    destinations: tuple[HTTPDestination, ...]
    max_redirects: int = _DEFAULT_MAX_REDIRECTS

    @classmethod
    def start(
        cls,
        source_url: str,
        authorization: AssessmentAuthorization,
        port_policy: TCPPortPolicy,
        max_redirects: int = _DEFAULT_MAX_REDIRECTS,
    ) -> "HTTPRedirectChain":
        """Start a chain with one authorized source destination."""
        if type(max_redirects) is not int:
            raise TypeError("max_redirects must be an integer")

        if not 0 <= max_redirects <= _MAX_REDIRECT_LIMIT:
            raise ValueError(
                "max_redirects must be between 0 and 20"
            )

        source = authorize_http_url(
            source_url,
            authorization,
            port_policy,
        )

        return cls(
            authorization=authorization,
            port_policy=port_policy,
            destinations=(source,),
            max_redirects=max_redirects,
        )

    @property
    def redirect_count(self) -> int:
        """Return the number of redirects already accepted."""
        return len(self.destinations) - 1

    @property
    def current(self) -> HTTPDestination:
        """Return the most recently authorized destination."""
        return self.destinations[-1]

    def follow(self, location: str) -> "HTTPRedirectChain":
        """Authorize one additional redirect and return a new chain."""
        if self.redirect_count >= self.max_redirects:
            raise AuthorizationError(
                "HTTP redirect limit exceeded"
            )

        current = self.current
        hostname = current.hostname

        if ":" in hostname:
            hostname = f"[{hostname}]"

        source_url = (
            f"{current.scheme}://{hostname}:{current.port}"
            f"{current.path_and_query}"
        )

        destination = authorize_http_redirect(
            source_url,
            location,
            self.authorization,
            self.port_policy,
        )

        if destination in self.destinations:
            raise AuthorizationError(
                "HTTP redirect loop detected"
            )

        return HTTPRedirectChain(
            authorization=self.authorization,
            port_policy=self.port_policy,
            destinations=self.destinations + (destination,),
            max_redirects=self.max_redirects,
        )
