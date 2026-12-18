
"""Tests for authorized connection destination binding."""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import (
    ConnectionBinding,
    bind_authorized_connection,
)
from scopeforgex.hostname_policy import authorize_hostname_resolution


def make_resolution(
    *addresses: str,
) -> object:
    """Build a resolution through the authorization policy."""
    authorization = AssessmentAuthorization(
        acknowledged=True,
        allowed_targets=(
            "example.com",
            "192.0.2.0/24",
            "2001:db8::/32",
        ),
    )
    return authorize_hostname_resolution(
        "example.com",
        addresses,
        authorization,
    )


def test_binding_selects_first_authorized_address() -> None:
    """The default binding selects the first authorized address."""
    resolution = make_resolution("192.0.2.10", "2001:db8::10")

    binding = bind_authorized_connection(resolution, 443)  # type: ignore[arg-type]

    assert isinstance(binding, ConnectionBinding)
    assert binding.hostname == "example.com"
    assert binding.address == ip_address("192.0.2.10")
    assert binding.port == 443


def test_binding_selects_requested_authorized_address() -> None:
    """A valid index selects another authorized address."""
    resolution = make_resolution("192.0.2.10", "2001:db8::10")

    binding = bind_authorized_connection(  # type: ignore[arg-type]
        resolution,
        8443,
        address_index=1,
    )

    assert binding.address == ip_address("2001:db8::10")
    assert binding.port == 8443


@pytest.mark.parametrize("port", [1, 80, 443, 65535])
def test_valid_connection_ports(port: int) -> None:
    """Valid TCP/UDP port numbers are accepted."""
    resolution = make_resolution("192.0.2.10")

    binding = bind_authorized_connection(  # type: ignore[arg-type]
        resolution,
        port,
    )

    assert binding.port == port


@pytest.mark.parametrize("port", [0, -1, 65536, 100000])
def test_invalid_connection_ports_rejected(port: int) -> None:
    """Ports outside the valid range are rejected."""
    resolution = make_resolution("192.0.2.10")

    with pytest.raises(ValueError, match="port"):
        bind_authorized_connection(  # type: ignore[arg-type]
            resolution,
            port,
        )


@pytest.mark.parametrize("port", [True, False, "443", None])
def test_invalid_port_types_rejected(port: object) -> None:
    """Ports must be actual integers, not booleans or strings."""
    resolution = make_resolution("192.0.2.10")

    with pytest.raises(TypeError, match="port"):
        bind_authorized_connection(  # type: ignore[arg-type]
            resolution,
            port,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("index", [-1, 1, 100])
def test_invalid_address_indexes_rejected(index: int) -> None:
    """An address index must refer to an authorized result."""
    resolution = make_resolution("192.0.2.10")

    with pytest.raises(IndexError, match="address_index"):
        bind_authorized_connection(  # type: ignore[arg-type]
            resolution,
            443,
            address_index=index,
        )


@pytest.mark.parametrize("index", [True, False, "0", None])
def test_invalid_address_index_types_rejected(index: object) -> None:
    """Address indexes must be actual integers."""
    resolution = make_resolution("192.0.2.10")

    with pytest.raises(TypeError, match="address_index"):
        bind_authorized_connection(  # type: ignore[arg-type]
            resolution,
            443,
            address_index=index,  # type: ignore[arg-type]
        )


def test_invalid_resolution_type_rejected() -> None:
    """Binding requires an authorized resolution object."""
    with pytest.raises(TypeError, match="resolution"):
        bind_authorized_connection(  # type: ignore[arg-type]
            None,
            443,
        )


def test_binding_is_immutable() -> None:
    """A connection binding cannot be reassigned."""
    resolution = make_resolution("192.0.2.10")
    binding = bind_authorized_connection(  # type: ignore[arg-type]
        resolution,
        443,
    )

    with pytest.raises(FrozenInstanceError):
        binding.port = 80  # type: ignore[misc]


def test_direct_binding_rejects_invalid_address_type() -> None:
    """Direct binding construction rejects non-IP addresses."""
    with pytest.raises(TypeError, match="address"):
        ConnectionBinding(
            hostname="example.com",
            address="192.0.2.10",  # type: ignore[arg-type]
            port=443,
        )


def test_direct_binding_rejects_empty_hostname() -> None:
    """Direct binding construction rejects empty hostnames."""
    with pytest.raises(AuthorizationError, match="hostname"):
        ConnectionBinding(
            hostname="",
            address=ip_address("192.0.2.10"),
            port=443,
        )
