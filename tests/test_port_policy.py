
"""Regression tests for explicit TCP destination-port authorization.

These tests validate port policy declarations and enforcement.
No network I/O is performed.
"""

from dataclasses import FrozenInstanceError

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.port_policy import TCPPortPolicy


def test_single_authorized_port() -> None:
    """A single valid TCP port is accepted."""
    policy = TCPPortPolicy(allowed_ports=(443,))

    assert policy.allowed_ports == (443,)
    assert policy.permits(443) is True
    assert policy.permits(80) is False


def test_multiple_authorized_ports() -> None:
    """Multiple explicitly declared TCP ports are accepted."""
    policy = TCPPortPolicy(
        allowed_ports=(22, 80, 443, 8443),
    )

    assert policy.allowed_ports == (22, 80, 443, 8443)

    for port in (22, 80, 443, 8443):
        assert policy.permits(port) is True


@pytest.mark.parametrize(
    "port",
    [1, 22, 80, 443, 8080, 8443, 65535],
)
def test_valid_port_boundaries(port: int) -> None:
    """Valid destination ports can be explicitly authorized."""
    policy = TCPPortPolicy(allowed_ports=(port,))

    assert policy.permits(port) is True


def test_empty_port_policy_rejected() -> None:
    """An empty allowlist must fail closed."""
    with pytest.raises(AuthorizationError, match="at least one"):
        TCPPortPolicy(allowed_ports=())


@pytest.mark.parametrize(
    "ports",
    [
        [80, 443],
        {80, 443},
        "80,443",
        None,
        443,
    ],
)
def test_invalid_allowlist_types_rejected(ports: object) -> None:
    """Port declarations must use an immutable tuple."""
    with pytest.raises(TypeError, match="tuple"):
        TCPPortPolicy(
            allowed_ports=ports,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "port",
    [
        0,
        -1,
        -443,
        65536,
        100000,
    ],
)
def test_invalid_port_values_rejected(port: int) -> None:
    """Out-of-range port numbers are rejected."""
    with pytest.raises(ValueError, match="between 1 and 65535"):
        TCPPortPolicy(allowed_ports=(port,))


@pytest.mark.parametrize(
    "port",
    [
        True,
        False,
        "443",
        443.0,
        None,
    ],
)
def test_invalid_port_element_types_rejected(port: object) -> None:
    """Booleans, strings, floats, and None are invalid ports."""
    with pytest.raises(TypeError, match="integers"):
        TCPPortPolicy(
            allowed_ports=(port,),  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "ports",
    [
        (443, 443),
        (80, 443, 80),
        (1, 65535, 1),
    ],
)
def test_duplicate_ports_rejected(ports: tuple[int, ...]) -> None:
    """Duplicate entries must not be silently accepted."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        TCPPortPolicy(allowed_ports=ports)


def test_maximum_allowlist_size_accepted() -> None:
    """All 65535 valid ports form a valid explicit declaration."""
    policy = TCPPortPolicy(
        allowed_ports=tuple(range(1, 65536)),
    )

    assert len(policy.allowed_ports) == 65535
    assert policy.permits(1) is True
    assert policy.permits(65535) is True


def test_oversized_allowlist_rejected() -> None:
    """Declarations exceeding the maximum size are rejected."""
    with pytest.raises(AuthorizationError, match="maximum size"):
        TCPPortPolicy(
            allowed_ports=tuple(range(1, 65536)) + (1,),
        )


@pytest.mark.parametrize(
    "port",
    [22, 80, 443, 8443],
)
def test_require_accepts_authorized_port(port: int) -> None:
    """Explicitly authorized ports pass require()."""
    policy = TCPPortPolicy(
        allowed_ports=(22, 80, 443, 8443),
    )

    assert policy.require(port) is None


@pytest.mark.parametrize(
    "port",
    [1, 21, 25, 3306, 5432, 65535],
)
def test_require_rejects_unauthorized_port(port: int) -> None:
    """Ports outside the allowlist raise AuthorizationError."""
    policy = TCPPortPolicy(
        allowed_ports=(22, 80, 443, 8443),
    )

    with pytest.raises(AuthorizationError, match="outside authorized"):
        policy.require(port)


@pytest.mark.parametrize(
    "port",
    [
        True,
        False,
        "443",
        443.0,
        None,
        -1,
        0,
        65536,
    ],
)
def test_permits_fails_closed_for_invalid_input(port: object) -> None:
    """Malformed port queries never return authorization."""
    policy = TCPPortPolicy(allowed_ports=(443,))

    assert policy.permits(port) is False  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "port",
    [
        True,
        False,
        "443",
        None,
        0,
        65536,
    ],
)
def test_require_fails_closed_for_invalid_input(port: object) -> None:
    """Malformed port requests raise AuthorizationError."""
    policy = TCPPortPolicy(allowed_ports=(443,))

    with pytest.raises(AuthorizationError, match="outside authorized"):
        policy.require(port)  # type: ignore[arg-type]


def test_port_policy_is_immutable() -> None:
    """The declared allowlist cannot be reassigned."""
    policy = TCPPortPolicy(allowed_ports=(80, 443))

    with pytest.raises(FrozenInstanceError):
        policy.allowed_ports = (22,)  # type: ignore[misc]


def test_port_policy_preserves_declared_order() -> None:
    """The allowlist preserves the explicitly supplied order."""
    policy = TCPPortPolicy(
        allowed_ports=(8443, 443, 80, 22),
    )

    assert policy.allowed_ports == (8443, 443, 80, 22)


def test_unauthorized_port_does_not_modify_policy() -> None:
    """Rejected requests cannot mutate the declared allowlist."""
    policy = TCPPortPolicy(allowed_ports=(80, 443))

    with pytest.raises(AuthorizationError):
        policy.require(3306)

    assert policy.allowed_ports == (80, 443)
