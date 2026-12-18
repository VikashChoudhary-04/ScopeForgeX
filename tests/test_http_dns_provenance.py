
"""Offline regression tests for HTTP DNS provenance validation.

DNS evidence is supplied directly. No real DNS or network I/O occurs.
"""

from dataclasses import FrozenInstanceError
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.dns_policy import AuthorizedResolution
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_dns_provenance import (
    HTTPDNSProvenance,
    validate_http_dns_provenance,
)
from scopeforgex.http_url_policy import HTTPDestination
from scopeforgex.port_policy import TCPPortPolicy


def make_authorization(
    *,
    acknowledged: bool = True,
    targets: tuple[str, ...] = (
        "example.com",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
) -> AssessmentAuthorization:
    """Construct an explicit hostname and IP authorization scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def make_plan(
    *,
    scheme: str = "https",
    hostname: str = "example.com",
    port: int = 443,
    path: str = "/start",
    binding_hostname: str | None = None,
    binding_ip: str = "192.0.2.10",
    binding_port: int | None = None,
) -> HTTPConnectionPlan:
    """Construct HTTP metadata and an explicit IP-pinned binding."""
    return HTTPConnectionPlan(
        destination=HTTPDestination(
            scheme=scheme,
            hostname=hostname,
            port=port,
            path_and_query=path,
        ),
        binding=ConnectionBinding(
            hostname=(
                hostname
                if binding_hostname is None
                else binding_hostname
            ),
            address=ip_address(binding_ip),
            port=port if binding_port is None else binding_port,
        ),
    )


def make_resolution(
    *addresses: str,
    hostname: str = "example.com",
) -> AuthorizedResolution:
    """Construct supplied DNS evidence without resolving anything."""
    return AuthorizedResolution(
        hostname=hostname,
        addresses=tuple(ip_address(value) for value in addresses),
    )


def validate(
    plan: HTTPConnectionPlan | None = None,
    resolution: AuthorizedResolution | None = None,
    *,
    authorization: AssessmentAuthorization | None = None,
    ports: tuple[int, ...] = (80, 443, 8443),
) -> HTTPDNSProvenance:
    """Validate a plan against explicitly supplied DNS evidence."""
    return validate_http_dns_provenance(
        plan=make_plan() if plan is None else plan,
        resolution=(
            make_resolution("192.0.2.10")
            if resolution is None
            else resolution
        ),
        authorization=(
            make_authorization()
            if authorization is None
            else authorization
        ),
        port_policy=TCPPortPolicy(ports),
    )


def test_valid_dns_provenance() -> None:
    """Matching authorized DNS evidence is accepted."""
    plan = make_plan()
    resolution = make_resolution("192.0.2.10")

    result = validate(plan, resolution)

    assert result.plan == plan
    assert result.resolution == resolution
    assert result.plan.binding.address == ip_address("192.0.2.10")


def test_multiple_authorized_dns_answers() -> None:
    """The selected address may be one of several authorized answers."""
    resolution = make_resolution(
        "192.0.2.10",
        "192.0.2.11",
    )

    result = validate(
        make_plan(binding_ip="192.0.2.11"),
        resolution,
    )

    assert result.plan.binding.address in result.resolution.addresses
    assert len(result.resolution.addresses) == 2


def test_authorized_ipv6_dns_evidence() -> None:
    """An authorized IPv6 binding must match its DNS evidence."""
    plan = make_plan(binding_ip="2001:db8::10")
    resolution = make_resolution("2001:db8::10")

    result = validate(plan, resolution)

    assert result.plan.binding.address == ip_address("2001:db8::10")


@pytest.mark.parametrize(
    "binding_ip",
    [
        "192.0.2.11",
        "192.0.2.200",
        "2001:db8::10",
    ],
)
def test_selected_ip_missing_from_evidence_rejected(
    binding_ip: str,
) -> None:
    """An in-scope IP is insufficient unless DNS evidence contains it."""
    with pytest.raises(AuthorizationError, match="absent"):
        validate(
            make_plan(binding_ip=binding_ip),
            make_resolution("192.0.2.10"),
        )


@pytest.mark.parametrize(
    "addresses",
    [
        ("198.51.100.10",),
        ("192.0.2.10", "198.51.100.10"),
        ("127.0.0.1",),
        ("::1",),
        ("fe80::1",),
    ],
)
def test_out_of_scope_dns_evidence_rejected(
    addresses: tuple[str, ...],
) -> None:
    """Every DNS answer must remain within declared IP scope."""
    with pytest.raises(AuthorizationError):
        validate(
            resolution=make_resolution(*addresses),
        )


def test_empty_dns_evidence_rejected() -> None:
    """Empty resolution evidence cannot authorize a connection."""
    with pytest.raises(AuthorizationError, match="no addresses"):
        validate(resolution=make_resolution())


def test_duplicate_dns_evidence_rejected() -> None:
    """Duplicate DNS addresses are rejected during revalidation."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        validate(
            resolution=make_resolution(
                "192.0.2.10",
                "192.0.2.10",
            ),
        )


def test_mismatched_resolution_hostname_rejected() -> None:
    """DNS evidence must identify the HTTP destination hostname."""
    with pytest.raises(AuthorizationError, match="hostname"):
        validate(
            resolution=make_resolution(
                "192.0.2.10",
                hostname="api.example.com",
            ),
        )


def test_mismatched_binding_hostname_rejected() -> None:
    """A connection binding cannot substitute another hostname."""
    with pytest.raises(AuthorizationError, match="hostname"):
        validate(
            plan=make_plan(
                binding_hostname="api.example.com",
            ),
        )


def test_mismatched_binding_port_rejected() -> None:
    """The bound TCP port must match the HTTP destination port."""
    with pytest.raises(AuthorizationError, match="port"):
        validate(
            plan=make_plan(binding_port=8443),
        )


@pytest.mark.parametrize(
    "port",
    [22, 8080, 9000],
)
def test_unauthorized_destination_port_rejected(
    port: int,
) -> None:
    """HTTP destination ports must be explicitly allowed."""
    with pytest.raises(AuthorizationError, match="port"):
        validate(plan=make_plan(port=port))


@pytest.mark.parametrize(
    "scheme",
    ["ftp", "file", "javascript"],
)
def test_unsupported_scheme_rejected(scheme: str) -> None:
    """DNS evidence cannot authorize non-HTTP protocols."""
    with pytest.raises(AuthorizationError):
        validate(plan=make_plan(scheme=scheme))


def test_out_of_scope_destination_hostname_rejected() -> None:
    """An unauthorized HTTP hostname cannot use valid IP evidence."""
    with pytest.raises(AuthorizationError):
        validate(plan=make_plan(hostname="evil.test"))


def test_invalid_url_metadata_rejected() -> None:
    """Malformed URL metadata cannot bypass URL authorization."""
    with pytest.raises(AuthorizationError):
        validate(plan=make_plan(path="/bad path"))


def test_unacknowledged_authorization_rejected() -> None:
    """DNS provenance validation requires explicit acknowledgement."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        validate(
            authorization=make_authorization(
                acknowledged=False,
            ),
        )


def test_hostname_only_scope_rejected() -> None:
    """Hostname scope alone cannot authorize the DNS destination IP."""
    with pytest.raises(AuthorizationError):
        validate(
            authorization=make_authorization(
                targets=("example.com",),
            ),
        )


def test_ip_only_scope_rejected() -> None:
    """IP scope alone cannot authorize the HTTP destination hostname."""
    with pytest.raises(AuthorizationError):
        validate(
            authorization=make_authorization(
                targets=("192.0.2.0/24",),
            ),
        )


def test_invalid_plan_type_rejected() -> None:
    """Only structured HTTP connection plans are accepted."""
    with pytest.raises(TypeError, match="plan"):
        validate_http_dns_provenance(
            plan=None,  # type: ignore[arg-type]
            resolution=make_resolution("192.0.2.10"),
            authorization=make_authorization(),
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_resolution_type_rejected() -> None:
    """DNS evidence must use the authorized resolution structure."""
    with pytest.raises(TypeError, match="resolution"):
        validate_http_dns_provenance(
            plan=make_plan(),
            resolution=None,  # type: ignore[arg-type]
            authorization=make_authorization(),
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_authorization_type_rejected() -> None:
    """The authorization policy must have the correct type."""
    with pytest.raises(TypeError, match="authorization"):
        validate_http_dns_provenance(
            plan=make_plan(),
            resolution=make_resolution("192.0.2.10"),
            authorization=None,  # type: ignore[arg-type]
            port_policy=TCPPortPolicy((443,)),
        )


def test_invalid_port_policy_type_rejected() -> None:
    """A TCP port authorization policy is mandatory."""
    with pytest.raises(TypeError, match="port_policy"):
        validate_http_dns_provenance(
            plan=make_plan(),
            resolution=make_resolution("192.0.2.10"),
            authorization=make_authorization(),
            port_policy=None,  # type: ignore[arg-type]
        )


def test_provenance_result_is_immutable() -> None:
    """Accepted provenance evidence cannot be reassigned."""
    result = validate()

    with pytest.raises(FrozenInstanceError):
        result.plan = None  # type: ignore[misc]


def test_provenance_validation_performs_no_network_io() -> None:
    """Evidence validation must not perform DNS or socket operations."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as dns,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket creation"),
        ) as socket,
    ):
        result = validate()

    assert result.plan.binding.address == ip_address("192.0.2.10")
    dns.assert_not_called()
    socket.assert_not_called()
