
"""Secure TLS context creation for authorized HTTPS connections.

This module creates client-side TLS contexts with certificate
verification, hostname verification, and TLS 1.2 or newer.

It does not resolve hostnames, create sockets, connect to servers,
perform TLS handshakes, or bypass authorization checks.

The transport layer remains responsible for connecting to the
authorized pinned IP address and passing the authorized hostname
as server_hostname during TLS negotiation.
"""

import ssl
from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError


@dataclass(frozen=True, slots=True)
class TLSPolicy:
    """Security requirements for outbound HTTPS connections."""

    minimum_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2
    verify_certificates: bool = True
    verify_hostname: bool = True

    def __post_init__(self) -> None:
        """Reject configurations that weaken TLS security."""
        if not isinstance(self.minimum_version, ssl.TLSVersion):
            raise TypeError(
                "minimum_version must be an ssl.TLSVersion"
            )

        if self.minimum_version not in (
            ssl.TLSVersion.TLSv1_2,
            ssl.TLSVersion.TLSv1_3,
        ):
            raise AuthorizationError(
                "minimum TLS version must be TLS 1.2 or newer"
            )

        if type(self.verify_certificates) is not bool:
            raise TypeError(
                "verify_certificates must be a boolean"
            )

        if type(self.verify_hostname) is not bool:
            raise TypeError(
                "verify_hostname must be a boolean"
            )

        if not self.verify_certificates:
            raise AuthorizationError(
                "TLS certificate verification cannot be disabled"
            )

        if not self.verify_hostname:
            raise AuthorizationError(
                "TLS hostname verification cannot be disabled"
            )


def create_tls_context(
    policy: TLSPolicy | None = None,
) -> ssl.SSLContext:
    """Create a verified TLS client context without network access.

    The operating system's trusted certificate authorities are used
    through Python's default SSL configuration.

    Only HTTP/1.1 is advertised through ALPN because the current
    HTTP parser does not implement HTTP/2.

    A TLS handshake is not performed by this function.
    """
    if policy is None:
        policy = TLSPolicy()

    if not isinstance(policy, TLSPolicy):
        raise TypeError(
            "policy must be a TLSPolicy"
        )

    # Revalidate even if a frozen policy was constructed through
    # an unconventional mechanism or subsequently tampered with.
    policy.__post_init__()

    context = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH,
    )

    context.minimum_version = policy.minimum_version
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True

    context.set_alpn_protocols(["http/1.1"])

    if (
        context.verify_mode != ssl.CERT_REQUIRED
        or not context.check_hostname
    ):
        raise AuthorizationError(
            "TLS context does not enforce peer verification"
        )

    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise AuthorizationError(
            "TLS context permits an unsupported protocol version"
        )

    return context
