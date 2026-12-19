
"""Offline regression tests for secure TLS client context creation."""

import socket
import ssl
from dataclasses import FrozenInstanceError
from unittest.mock import patch

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.tls_context import TLSPolicy, create_tls_context


def test_default_policy() -> None:
    """Default TLS requirements are secure."""
    policy = TLSPolicy()

    assert policy.minimum_version == ssl.TLSVersion.TLSv1_2
    assert policy.verify_certificates is True
    assert policy.verify_hostname is True


@pytest.mark.parametrize(
    "version",
    [
        ssl.TLSVersion.TLSv1_2,
        ssl.TLSVersion.TLSv1_3,
    ],
)
def test_supported_minimum_versions(
    version: ssl.TLSVersion,
) -> None:
    """TLS 1.2 and TLS 1.3 are valid minimum versions."""
    policy = TLSPolicy(minimum_version=version)

    assert policy.minimum_version == version


@pytest.mark.parametrize(
    "version",
    [
        ssl.TLSVersion.MINIMUM_SUPPORTED,
        ssl.TLSVersion.SSLv3,
        ssl.TLSVersion.TLSv1,
        ssl.TLSVersion.TLSv1_1,
    ],
)
def test_legacy_minimum_versions_rejected(
    version: ssl.TLSVersion,
) -> None:
    """Legacy and unrestricted minimum versions are forbidden."""
    with pytest.raises(AuthorizationError, match="TLS 1.2"):
        TLSPolicy(minimum_version=version)


def test_maximum_supported_is_not_a_minimum() -> None:
    """The maximum-supported sentinel is not an allowed minimum."""
    with pytest.raises(AuthorizationError, match="TLS 1.2"):
        TLSPolicy(
            minimum_version=ssl.TLSVersion.MAXIMUM_SUPPORTED,
        )


@pytest.mark.parametrize(
    "value",
    [None, True, False, 1, 1.2, "TLSv1_2"],
)
def test_invalid_minimum_version_types(value: object) -> None:
    """Only actual TLSVersion enum values are accepted."""
    with pytest.raises(TypeError, match="minimum_version"):
        TLSPolicy(
            minimum_version=value,  # type: ignore[arg-type]
        )


def test_certificate_verification_cannot_be_disabled() -> None:
    """A policy cannot disable peer certificate verification."""
    with pytest.raises(AuthorizationError, match="certificate"):
        TLSPolicy(verify_certificates=False)


def test_hostname_verification_cannot_be_disabled() -> None:
    """A policy cannot disable certificate hostname verification."""
    with pytest.raises(AuthorizationError, match="hostname"):
        TLSPolicy(verify_hostname=False)


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false", [], {}],
)
def test_invalid_certificate_verification_types(
    value: object,
) -> None:
    """Certificate verification requires a real boolean."""
    with pytest.raises(TypeError, match="verify_certificates"):
        TLSPolicy(
            verify_certificates=value,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true", "false", [], {}],
)
def test_invalid_hostname_verification_types(
    value: object,
) -> None:
    """Hostname verification requires a real boolean."""
    with pytest.raises(TypeError, match="verify_hostname"):
        TLSPolicy(
            verify_hostname=value,  # type: ignore[arg-type]
        )


def test_policy_is_immutable() -> None:
    """Validated TLS policy fields cannot be reassigned."""
    policy = TLSPolicy()

    with pytest.raises(FrozenInstanceError):
        policy.minimum_version = (  # type: ignore[misc]
            ssl.TLSVersion.TLSv1_3
        )


def test_default_context() -> None:
    """The factory creates a verified client-side SSL context."""
    context = create_tls_context()

    assert isinstance(context, ssl.SSLContext)
    assert context.protocol == ssl.PROTOCOL_TLS_CLIENT
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize(
    "version",
    [
        ssl.TLSVersion.TLSv1_2,
        ssl.TLSVersion.TLSv1_3,
    ],
)
def test_context_uses_requested_minimum_version(
    version: ssl.TLSVersion,
) -> None:
    """The configured minimum is applied to the context."""
    context = create_tls_context(
        TLSPolicy(minimum_version=version)
    )

    assert context.minimum_version == version
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_context_is_not_server_context() -> None:
    """The factory must produce a client-side TLS context."""
    context = create_tls_context()

    assert context.protocol == ssl.PROTOCOL_TLS_CLIENT


def test_context_rejects_invalid_policy_type() -> None:
    """Only TLSPolicy objects may configure the factory."""
    with pytest.raises(TypeError, match="policy"):
        create_tls_context("insecure")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "value",
    [None, 0, False, "no"],
)
def test_explicit_invalid_policy_values(value: object) -> None:
    """None selects defaults; other invalid objects are rejected."""
    if value is None:
        assert isinstance(create_tls_context(None), ssl.SSLContext)
    else:
        with pytest.raises(TypeError, match="policy"):
            create_tls_context(value)  # type: ignore[arg-type]


def test_policy_revalidated_before_context_creation() -> None:
    """A policy with tampered fields cannot bypass validation."""
    policy = TLSPolicy()

    object.__setattr__(
        policy,
        "verify_certificates",
        False,
    )

    with pytest.raises(AuthorizationError, match="certificate"):
        create_tls_context(policy)


def test_tampered_hostname_policy_rejected() -> None:
    """Tampered hostname-verification settings are rejected."""
    policy = TLSPolicy()

    object.__setattr__(
        policy,
        "verify_hostname",
        False,
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        create_tls_context(policy)


def test_tampered_minimum_version_rejected() -> None:
    """Tampered legacy protocol settings are rejected."""
    policy = TLSPolicy()

    object.__setattr__(
        policy,
        "minimum_version",
        ssl.TLSVersion.TLSv1,
    )

    with pytest.raises(AuthorizationError, match="TLS 1.2"):
        create_tls_context(policy)


def test_tampered_minimum_version_type_rejected() -> None:
    """Tampered non-enum protocol settings are rejected."""
    policy = TLSPolicy()

    object.__setattr__(
        policy,
        "minimum_version",
        "TLSv1_2",
    )

    with pytest.raises(TypeError, match="minimum_version"):
        create_tls_context(policy)


def test_each_call_creates_separate_context() -> None:
    """Separate requests receive independent SSL contexts."""
    first = create_tls_context()
    second = create_tls_context()

    assert first is not second


def test_alpn_configuration() -> None:
    """The factory advertises only the supported HTTP protocol."""
    with patch(
        "ssl.SSLContext.set_alpn_protocols",
        autospec=True,
    ) as set_alpn:
        context = create_tls_context()

    assert isinstance(context, ssl.SSLContext)
    set_alpn.assert_called_once_with(context, ["http/1.1"])


def test_uses_server_authentication_purpose() -> None:
    """The factory requests a server-authenticated TLS context."""
    original = ssl.create_default_context

    purposes: list[ssl.Purpose] = []

    def capture_context(
        *,
        purpose: ssl.Purpose,
    ) -> ssl.SSLContext:
        purposes.append(purpose)
        return original(purpose=purpose)

    with patch(
        "scopeforgex.tls_context.ssl.create_default_context",
        side_effect=capture_context,
    ):
        context = create_tls_context()

    assert isinstance(context, ssl.SSLContext)
    assert purposes == [ssl.Purpose.SERVER_AUTH]


def test_factory_does_not_connect_to_network() -> None:
    """Creating a TLS context must not open network connections."""
    with (
        patch.object(
            socket,
            "getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as lookup,
        patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected TCP connection"),
        ) as connect,
        patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("unexpected socket connect"),
        ) as socket_connect,
    ):
        context = create_tls_context()

    assert isinstance(context, ssl.SSLContext)
    lookup.assert_not_called()
    connect.assert_not_called()
    socket_connect.assert_not_called()


def test_factory_does_not_wrap_a_socket() -> None:
    """TLS negotiation is not performed during context creation."""
    with patch.object(
        ssl.SSLContext,
        "wrap_socket",
        autospec=True,
    ) as wrap_socket:
        context = create_tls_context()

    assert isinstance(context, ssl.SSLContext)
    wrap_socket.assert_not_called()
