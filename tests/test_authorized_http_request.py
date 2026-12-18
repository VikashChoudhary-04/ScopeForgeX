
"""Offline tests for authorization-bound HTTP request preparation."""

from dataclasses import FrozenInstanceError, replace
from ipaddress import ip_address
from unittest.mock import patch

import pytest

from scopeforgex.authorization import (
    AssessmentAuthorization,
    AuthorizationError,
)
from scopeforgex.authorized_http_request import (
    AuthorizedHTTPRequest,
    prepare_authorized_http_request,
)
from scopeforgex.connection_binding import ConnectionBinding
from scopeforgex.dns_policy import AuthorizedResolution
from scopeforgex.http_connection_plan import HTTPConnectionPlan
from scopeforgex.http_dns_provenance import HTTPDNSProvenance
from scopeforgex.http_request_policy import HTTPRequestPolicy
from scopeforgex.http_url_policy import HTTPDestination
from scopeforgex.port_policy import TCPPortPolicy


def authorization(
    *,
    acknowledged: bool = True,
    targets: tuple[str, ...] = (
        "example.test",
        "192.0.2.0/24",
        "2001:db8::/32",
    ),
) -> AssessmentAuthorization:
    """Provide explicit offline test scope."""
    return AssessmentAuthorization(
        acknowledged=acknowledged,
        allowed_targets=targets,
    )


def evidence(
    *,
    hostname: str = "example.test",
    address: str = "192.0.2.10",
    port: int = 443,
    scheme: str = "https",
    path: str = "/check?q=1",
    addresses: tuple[str, ...] | None = None,
) -> HTTPDNSProvenance:
    """Construct consistent synthetic DNS and connection evidence."""
    resolved = addresses if addresses is not None else (address,)

    destination = HTTPDestination(
        scheme=scheme,
        hostname=hostname,
        port=port,
        path_and_query=path,
    )
    binding = ConnectionBinding(
        hostname=hostname,
        address=ip_address(address),
        port=port,
    )
    resolution = AuthorizedResolution(
        hostname=hostname,
        addresses=tuple(ip_address(item) for item in resolved),
    )
    return HTTPDNSProvenance(
        plan=HTTPConnectionPlan(
            destination=destination,
            binding=binding,
        ),
        resolution=resolution,
    )


def prepare(
    provenance: HTTPDNSProvenance | None = None,
    *,
    method: str = "GET",
    auth: AssessmentAuthorization | None = None,
    ports: TCPPortPolicy | None = None,
    policy: HTTPRequestPolicy | None = None,
) -> AuthorizedHTTPRequest:
    """Prepare a request using synthetic, explicitly authorized data."""
    return prepare_authorized_http_request(
        method=method,
        provenance=provenance if provenance is not None else evidence(),
        authorization=auth if auth is not None else authorization(),
        port_policy=ports if ports is not None else TCPPortPolicy((80, 443, 8443)),
        request_policy=policy if policy is not None else HTTPRequestPolicy(),
    )


def test_exact_authorized_get_request() -> None:
    """Request fields derive from the validated destination."""
    result = prepare()

    assert result.method == "GET"
    assert result.request_bytes == (
        b"GET /check?q=1 HTTP/1.1\r\n"
        b"Host: example.test\r\n"
        b"Connection: close\r\n"
        b"Accept-Encoding: identity\r\n"
        b"\r\n"
    )
    assert result.provenance == evidence()


def test_authorized_head_request() -> None:
    """HEAD uses the same authorized destination."""
    result = prepare(method="HEAD")

    assert result.method == "HEAD"
    assert result.request_bytes.startswith(
        b"HEAD /check?q=1 HTTP/1.1\r\n"
    )


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_permitted_methods(method: str) -> None:
    """Supported methods succeed under the default policy."""
    assert prepare(method=method).method == method


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "", "get"],
)
def test_disallowed_methods(method: str) -> None:
    """Disallowed methods fail before serialization."""
    with pytest.raises(AuthorizationError, match="method"):
        prepare(method=method)


def test_restricted_method_policy() -> None:
    """A GET-only policy rejects HEAD."""
    with pytest.raises(AuthorizationError, match="method"):
        prepare(
            method="HEAD",
            policy=HTTPRequestPolicy(allowed_methods=("GET",)),
        )


@pytest.mark.parametrize(
    ("scheme", "port", "expected"),
    [
        ("http", 80, b"Host: example.test\r\n"),
        ("https", 443, b"Host: example.test\r\n"),
        ("http", 8443, b"Host: example.test:8443\r\n"),
        ("https", 8443, b"Host: example.test:8443\r\n"),
    ],
)
def test_authorized_host_port_serialization(
    scheme: str,
    port: int,
    expected: bytes,
) -> None:
    """Host and port are taken from the authorized plan."""
    result = prepare(evidence(scheme=scheme, port=port))

    assert expected in result.request_bytes


@pytest.mark.parametrize(
    ("hostname", "address", "expected"),
    [
        ("192.0.2.10", "192.0.2.10", b"Host: 192.0.2.10\r\n"),
        ("2001:db8::10", "2001:db8::10", b"Host: [2001:db8::10]\r\n"),
    ],
)
def test_authorized_ip_literal_hosts(
    hostname: str,
    address: str,
    expected: bytes,
) -> None:
    """Authorized IPv4 and IPv6 literals produce valid Host headers."""
    result = prepare(evidence(hostname=hostname, address=address))

    assert expected in result.request_bytes


def test_authorized_ipv6_custom_port() -> None:
    """IPv6 Host formatting retains the authorized nondefault port."""
    result = prepare(
        evidence(
            hostname="2001:db8::10",
            address="2001:db8::10",
            port=8443,
        )
    )

    assert b"Host: [2001:db8::10]:8443\r\n" in result.request_bytes


def test_selected_ip_is_preserved() -> None:
    """The selected IP remains tied to supplied DNS evidence."""
    supplied = evidence(
        address="192.0.2.11",
        addresses=("192.0.2.10", "192.0.2.11"),
    )

    result = prepare(supplied)

    assert result.provenance.plan.binding.address == ip_address(
        "192.0.2.11"
    )
    assert result.provenance.resolution.addresses == (
        ip_address("192.0.2.10"),
        ip_address("192.0.2.11"),
    )


def test_missing_authorization_acknowledgement() -> None:
    """Explicit acknowledgement is mandatory."""
    with pytest.raises(AuthorizationError, match="acknowledgement"):
        prepare(auth=authorization(acknowledged=False))


def test_out_of_scope_hostname() -> None:
    """An unauthorized hostname cannot generate request bytes."""
    with pytest.raises(AuthorizationError):
        prepare(evidence(hostname="outside.test"))


def test_out_of_scope_selected_ip() -> None:
    """A selected address outside the declared IP scope is rejected."""
    with pytest.raises(AuthorizationError):
        prepare(
            evidence(
                address="198.51.100.10",
                addresses=("198.51.100.10",),
            )
        )


def test_out_of_scope_unselected_dns_answer() -> None:
    """Every DNS answer must be authorized, not only the selected IP."""
    with pytest.raises(AuthorizationError):
        prepare(
            evidence(
                addresses=("192.0.2.10", "198.51.100.10"),
            )
        )


def test_selected_ip_missing_from_dns_evidence() -> None:
    """A binding cannot select an IP absent from DNS evidence."""
    with pytest.raises(AuthorizationError, match="absent"):
        prepare(
            evidence(
                address="192.0.2.11",
                addresses=("192.0.2.10",),
            )
        )


def test_duplicate_dns_answers() -> None:
    """Duplicate DNS answers are rejected during revalidation."""
    with pytest.raises(AuthorizationError, match="duplicate"):
        prepare(
            evidence(
                addresses=("192.0.2.10", "192.0.2.10"),
            )
        )


def test_mismatched_binding_hostname() -> None:
    """The binding hostname must match the authorized destination."""
    original = evidence()
    altered = replace(
        original,
        plan=replace(
            original.plan,
            binding=replace(
                original.plan.binding,
                hostname="other.test",
            ),
        ),
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        prepare(altered)


def test_mismatched_binding_port() -> None:
    """The binding port must match the authorized destination."""
    original = evidence()
    altered = replace(
        original,
        plan=replace(
            original.plan,
            binding=replace(original.plan.binding, port=80),
        ),
    )

    with pytest.raises(AuthorizationError, match="port"):
        prepare(altered)


def test_mismatched_resolution_hostname() -> None:
    """DNS evidence must refer to the destination hostname."""
    original = evidence()
    altered = replace(
        original,
        resolution=replace(
            original.resolution,
            hostname="other.test",
        ),
    )

    with pytest.raises(AuthorizationError, match="hostname"):
        prepare(altered)


def test_unauthorized_port() -> None:
    """The authorized TCP port policy is enforced."""
    with pytest.raises(AuthorizationError):
        prepare(
            evidence(port=8080),
            ports=TCPPortPolicy((80, 443)),
        )


def test_tampered_destination_path() -> None:
    """Unsafe request targets are rejected even inside supplied plans."""
    with pytest.raises(AuthorizationError):
        prepare(evidence(path="/safe\r\nInjected: yes"))


def test_tampered_destination_scheme() -> None:
    """Unsupported schemes cannot pass destination revalidation."""
    with pytest.raises(AuthorizationError):
        prepare(evidence(scheme="ftp"))


def test_request_header_size_limit() -> None:
    """The serialized request must satisfy the request policy."""
    with pytest.raises(AuthorizationError, match="headers"):
        prepare(
            evidence(path="/" + "a" * 2000),
            policy=HTTPRequestPolicy(
                max_request_header_bytes=1024,
            ),
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("provenance", None),
        ("provenance", "invalid"),
        ("authorization", None),
        ("authorization", "invalid"),
        ("port_policy", None),
        ("port_policy", "invalid"),
        ("request_policy", None),
        ("request_policy", "invalid"),
    ],
)
def test_invalid_dependency_types(
    field: str,
    value: object,
) -> None:
    """Invalid dependency types fail before request construction."""
    arguments: dict[str, object] = {
        "method": "GET",
        "provenance": evidence(),
        "authorization": authorization(),
        "port_policy": TCPPortPolicy((80, 443)),
        "request_policy": HTTPRequestPolicy(),
    }
    arguments[field] = value

    with pytest.raises(TypeError):
        prepare_authorized_http_request(**arguments)  # type: ignore[arg-type]


def test_result_is_immutable() -> None:
    """Prepared request records cannot be reassigned."""
    result = prepare()

    with pytest.raises(FrozenInstanceError):
        result.method = "POST"  # type: ignore[misc]


def test_preparation_never_uses_network() -> None:
    """Preparation does not resolve DNS or open sockets."""
    with (
        patch(
            "socket.getaddrinfo",
            side_effect=AssertionError("unexpected DNS lookup"),
        ) as lookup,
        patch(
            "socket.socket",
            side_effect=AssertionError("unexpected socket"),
        ) as connection,
    ):
        result = prepare()

    assert result.request_bytes.startswith(b"GET ")
    lookup.assert_not_called()
    connection.assert_not_called()
