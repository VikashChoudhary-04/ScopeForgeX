
"""Authorize and plan HTTP connections across redirect chains.

Each redirect destination must independently pass URL, hostname,
TCP port, and resolved IP authorization.

The supplied DNS resolver may perform DNS I/O. This module does
not open TCP connections or issue HTTP requests.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_connection_plan import (
    HTTPConnectionPlan,
    plan_http_connection,
)
from scopeforgex.http_redirect_chain import HTTPRedirectChain
from scopeforgex.http_url_policy import HTTPDestination
from scopeforgex.resolver import DNSResolver


def _destination_url(destination: HTTPDestination) -> str:
    """Reconstruct an authorized URL for connection planning."""
    hostname = destination.hostname

    if ":" in hostname:
        hostname = f"[{hostname}]"

    return (
        f"{destination.scheme}://{hostname}:{destination.port}"
        f"{destination.path_and_query}"
    )


@dataclass(frozen=True, slots=True)
class HTTPRedirectConnectionPlan:
    """An authorized redirect chain and its current IP-pinned plan."""

    chain: HTTPRedirectChain
    connection: HTTPConnectionPlan

    @classmethod
    def start(
        cls,
        chain: HTTPRedirectChain,
        resolver: DNSResolver,
        address_index: int = 0,
    ) -> "HTTPRedirectConnectionPlan":
        """Plan the current destination of an authorized chain."""
        if not isinstance(chain, HTTPRedirectChain):
            raise TypeError("chain must be an HTTPRedirectChain")

        connection = plan_http_connection(
            url=_destination_url(chain.current),
            authorization=chain.authorization,
            port_policy=chain.port_policy,
            resolver=resolver,
            address_index=address_index,
        )

        if connection.destination != chain.current:
            raise AuthorizationError(
                "planned HTTP destination differs from redirect chain"
            )

        return cls(
            chain=chain,
            connection=connection,
        )

    def follow(
        self,
        location: str,
        resolver: DNSResolver,
        address_index: int = 0,
    ) -> "HTTPRedirectConnectionPlan":
        """Authorize and plan the next redirect without mutating state."""
        next_chain = self.chain.follow(location)

        return HTTPRedirectConnectionPlan.start(
            chain=next_chain,
            resolver=resolver,
            address_index=address_index,
        )
