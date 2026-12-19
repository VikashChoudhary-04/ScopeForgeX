
"""Verified TLS wrapping for an already-connected authorized TCP socket.

This module upgrades an existing TCP connection to TLS using the
hostname and pinned IP recorded in an authorized ConnectionBinding.

It does not resolve DNS, establish TCP connections, or authorize
targets independently.

The caller must obtain the TCP socket through the authorized
connection gateway and ensure that it is connected to the binding's
pinned address.

Certificate-chain verification and hostname verification are
mandatory. TLS negotiation failures close the supplied socket.
"""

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
    ) -> None:
        """Prepare a verified TLS context without connecting."""
        if policy is not None and not isinstance(policy, TLSPolicy):
            raise TypeError(
                "policy must be a TLSPolicy"
            )

        self._context = create_tls_context(policy)

    @property
    def context(self) -> ssl.SSLContext:
        """Return the verified TLS context used by this transport."""
        return self._context

    def wrap(
        self,
        *,
        connection: socket.socket,
        binding: ConnectionBinding,
    ) -> ssl.SSLSocket:
        """Perform a verified TLS handshake on an existing connection.

        The connection must already be connected to the authorized
        pinned IP and port. The binding hostname is used for SNI
        and certificate identity verification.

        Ownership transfers to the returned SSLSocket on success.
        On handshake or verification failure, the supplied socket
        is closed and the exception is propagated.
        """
        if not isinstance(connection, socket.socket):
            raise TypeError(
                "connection must be a socket.socket"
            )

        if not isinstance(binding, ConnectionBinding):
            raise TypeError(
                "binding must be a ConnectionBinding"
            )

        hostname = binding.hostname

        if not isinstance(hostname, str):
            raise TypeError(
                "binding hostname must be a string"
            )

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
                peer_ip = socket.inet_pton(
                    socket.AF_INET6
                    if binding.address.version == 6
                    else socket.AF_INET,
                    peer_address.split("%", 1)[0],
                )
                expected_ip = socket.inet_pton(
                    socket.AF_INET6
                    if binding.address.version == 6
                    else socket.AF_INET,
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

            return self._context.wrap_socket(
                connection,
                server_hostname=hostname,
                do_handshake_on_connect=True,
            )

        except Exception:
            connection.close()
            raise
