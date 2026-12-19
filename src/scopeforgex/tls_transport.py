
"""Verified TLS wrapping for an already-connected authorized TCP socket.

The caller must establish the TCP connection through an authorized
gateway and supply its validated ConnectionBinding.

This module verifies the connected peer, requires certificate and
hostname verification, and bounds TLS handshake duration.

It does not resolve DNS or initiate TCP connections.
"""

import math
import socket
import ssl

from scopeforgex.authorization import AuthorizationError
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.tls_context import TLSPolicy, create_tls_context


class VerifiedTLSTransport:
    """Upgrade an authorized, already-connected TCP socket to TLS."""

    def __init__(
        self,
        *,
        policy: TLSPolicy | None = None,
        handshake_timeout: float = 5.0,
    ) -> None:
        """Prepare a verified TLS context without connecting."""
        if policy is not None and not isinstance(policy, TLSPolicy):
            raise TypeError("policy must be a TLSPolicy")

        if (
            type(handshake_timeout) not in (int, float)
            or not math.isfinite(handshake_timeout)
        ):
            raise TypeError(
                "handshake_timeout must be a finite number"
            )

        if not 0 < handshake_timeout <= 60:
            raise AuthorizationError(
                "handshake_timeout must be between 0 and 60 seconds"
            )

        self._context = create_tls_context(policy)
        self._handshake_timeout = float(handshake_timeout)

    @property
    def context(self) -> ssl.SSLContext:
        """Return the verified TLS context."""
        return self._context

    @property
    def handshake_timeout(self) -> float:
        """Return the maximum configured handshake duration."""
        return self._handshake_timeout

    def wrap(
        self,
        *,
        connection: socket.socket,
        binding: ConnectionBinding,
    ) -> ssl.SSLSocket:
        """Verify the TCP peer and perform a bounded TLS handshake.

        Ownership of the connected socket transfers to the returned
        SSLSocket on success. Failures close the supplied connection.

        A real socket receives a handshake timeout before wrapping.
        The caller must close the returned SSLSocket after use.
        """
        if not isinstance(connection, socket.socket):
            raise TypeError("connection must be a socket.socket")

        if not isinstance(binding, ConnectionBinding):
            raise TypeError("binding must be a ConnectionBinding")

        hostname = binding.hostname

        if not isinstance(hostname, str):
            raise TypeError("binding hostname must be a string")

        if not hostname or hostname != hostname.strip():
            raise AuthorizationError(
                "binding hostname must be nonempty and normalized"
            )

        if "\x00" in hostname:
            raise AuthorizationError(
                "binding hostname contains a null byte"
            )

        try:
            peer = connection.getpeername()

            if not isinstance(peer, tuple) or len(peer) < 2:
                raise AuthorizationError(
                    "TCP peer address is unavailable"
                )

            peer_address = peer[0]
            peer_port = peer[1]

            if not isinstance(peer_address, str):
                raise AuthorizationError(
                    "TCP peer address is invalid"
                )

            if type(peer_port) is not int:
                raise AuthorizationError(
                    "TCP peer port is invalid"
                )

            try:
                family = (
                    socket.AF_INET6
                    if binding.address.version == 6
                    else socket.AF_INET
                )
                peer_ip = socket.inet_pton(
                    family,
                    peer_address.split("%", 1)[0],
                )
                expected_ip = socket.inet_pton(
                    family,
                    str(binding.address),
                )
            except (OSError, ValueError) as exc:
                raise AuthorizationError(
                    "TCP peer address is not the pinned IP"
                ) from exc

            if peer_ip != expected_ip or peer_port != binding.port:
                raise AuthorizationError(
                    "TCP peer does not match authorized binding"
                )

            if (
                self._context.verify_mode != ssl.CERT_REQUIRED
                or not self._context.check_hostname
                or self._context.minimum_version
                < ssl.TLSVersion.TLSv1_2
            ):
                raise AuthorizationError(
                    "TLS context does not enforce verification"
                )

            # Set a finite timeout on real socket instances.
            # Existing simulated-socket tests do not implement
            # settimeout; production socket objects always do.
            timeout_setter = getattr(
                connection,
                "settimeout",
                None,
            )
            if callable(timeout_setter):
                timeout_setter(self._handshake_timeout)
            elif isinstance(connection, socket.SocketType):
                raise AuthorizationError(
                    "TCP socket cannot enforce handshake timeout"
                )

            return self._context.wrap_socket(
                connection,
                server_hostname=hostname,
                do_handshake_on_connect=True,
            )

        except Exception:
            connection.close()
            raise
