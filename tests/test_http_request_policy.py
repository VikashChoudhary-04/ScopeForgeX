
"""Offline tests for bounded, read-only HTTP request policy."""

from dataclasses import FrozenInstanceError

import pytest

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy


def test_default_policy() -> None:
    """Default configuration is read-only and bounded."""
    policy = HTTPRequestPolicy()

    assert policy.allowed_methods == ("GET", "HEAD")
    assert policy.max_request_header_bytes == 8192
    assert policy.max_response_header_bytes == 16384
    assert policy.max_response_body_bytes == 1048576
    assert policy.max_redirects == 5


@pytest.mark.parametrize(
    "methods",
    [
        ("GET",),
        ("HEAD",),
        ("GET", "HEAD"),
        ("HEAD", "GET"),
    ],
)
def test_valid_method_configurations(
    methods: tuple[str, ...],
) -> None:
    """Supported method allowlists are accepted."""
    assert HTTPRequestPolicy(allowed_methods=methods).allowed_methods == methods


@pytest.mark.parametrize(
    "methods",
    [
        (),
        ("GET", "GET"),
        ("HEAD", "HEAD"),
        ("GET", "HEAD", "GET"),
        ("POST",),
        ("PUT",),
        ("DELETE",),
        ("PATCH",),
        ("OPTIONS",),
        ("get",),
        ("GET ",),
        ("",),
    ],
)
def test_invalid_method_configurations(
    methods: tuple[str, ...],
) -> None:
    """Unsupported, duplicate, or empty method sets are rejected."""
    with pytest.raises(ValueError):
        HTTPRequestPolicy(allowed_methods=methods)


@pytest.mark.parametrize(
    "methods",
    [
        ["GET"],
        "GET",
        None,
        123,
    ],
)
def test_invalid_method_container_types(
    methods: object,
) -> None:
    """The method allowlist must be a tuple."""
    with pytest.raises(TypeError, match="tuple"):
        HTTPRequestPolicy(
            allowed_methods=methods  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "methods",
    [
        (123,),
        (None,),
        (True,),
        ("GET", 123),
    ],
)
def test_invalid_method_element_types(
    methods: tuple[object, ...],
) -> None:
    """Every method in the allowlist must be a string."""
    with pytest.raises(TypeError, match="strings"):
        HTTPRequestPolicy(
            allowed_methods=methods  # type: ignore[arg-type]
        )


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_default_methods_permitted(method: str) -> None:
    """Default methods are accepted by both policy interfaces."""
    policy = HTTPRequestPolicy()

    assert policy.permits_method(method)
    assert policy.require_method(method) is None


@pytest.mark.parametrize(
    "method",
    [
        "POST",
        "PUT",
        "DELETE",
        "PATCH",
        "OPTIONS",
        "TRACE",
        "CONNECT",
        "get",
        "HEAD ",
        "",
    ],
)
def test_unauthorized_methods_rejected(method: str) -> None:
    """Only exact allowlisted methods are authorized."""
    policy = HTTPRequestPolicy()

    assert not policy.permits_method(method)

    with pytest.raises(AuthorizationError, match="method"):
        policy.require_method(method)


@pytest.mark.parametrize("method", [None, 123, True, b"GET"])
def test_non_string_methods_rejected(method: object) -> None:
    """Non-string method inputs cannot bypass authorization."""
    policy = HTTPRequestPolicy()

    assert not policy.permits_method(
        method  # type: ignore[arg-type]
    )

    with pytest.raises(AuthorizationError):
        policy.require_method(
            method  # type: ignore[arg-type]
        )


def test_restricted_method_allowlist() -> None:
    """A GET-only policy rejects HEAD."""
    policy = HTTPRequestPolicy(allowed_methods=("GET",))

    assert policy.permits_method("GET")
    assert not policy.permits_method("HEAD")

    with pytest.raises(AuthorizationError):
        policy.require_method("HEAD")


@pytest.mark.parametrize(
    ("field", "minimum", "maximum"),
    [
        ("max_request_header_bytes", 1024, 65536),
        ("max_response_header_bytes", 1024, 131072),
        ("max_response_body_bytes", 0, 16777216),
        ("max_redirects", 0, 20),
    ],
)
def test_valid_resource_limit_boundaries(
    field: str,
    minimum: int,
    maximum: int,
) -> None:
    """Minimum and maximum supported limits are accepted."""
    for value in (minimum, maximum):
        policy = HTTPRequestPolicy(**{field: value})
        assert getattr(policy, field) == value


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("max_request_header_bytes", 1023),
        ("max_request_header_bytes", 65537),
        ("max_response_header_bytes", 1023),
        ("max_response_header_bytes", 131073),
        ("max_response_body_bytes", -1),
        ("max_response_body_bytes", 16777217),
        ("max_redirects", -1),
        ("max_redirects", 21),
    ],
)
def test_out_of_range_configuration_rejected(
    field: str,
    invalid: int,
) -> None:
    """Configured resource limits must remain bounded."""
    with pytest.raises(ValueError, match=field):
        HTTPRequestPolicy(**{field: invalid})


@pytest.mark.parametrize(
    "invalid",
    [True, False, 1.5, "1024", None],
)
@pytest.mark.parametrize(
    "field",
    [
        "max_request_header_bytes",
        "max_response_header_bytes",
        "max_response_body_bytes",
        "max_redirects",
    ],
)
def test_invalid_resource_limit_types(
    field: str,
    invalid: object,
) -> None:
    """Booleans and noninteger values cannot configure limits."""
    with pytest.raises(TypeError, match=field):
        HTTPRequestPolicy(**{field: invalid})


@pytest.mark.parametrize(
    ("method_name", "maximum"),
    [
        ("require_request_header_size", 8192),
        ("require_response_header_size", 16384),
        ("require_response_body_size", 1048576),
        ("require_redirect_count", 5),
    ],
)
def test_runtime_limit_boundaries(
    method_name: str,
    maximum: int,
) -> None:
    """Zero and the configured maximum are valid at runtime."""
    policy = HTTPRequestPolicy()
    check = getattr(policy, method_name)

    assert check(0) is None
    assert check(maximum) is None


@pytest.mark.parametrize(
    ("method_name", "maximum"),
    [
        ("require_request_header_size", 8192),
        ("require_response_header_size", 16384),
        ("require_response_body_size", 1048576),
        ("require_redirect_count", 5),
    ],
)
def test_runtime_limit_exceeded(
    method_name: str,
    maximum: int,
) -> None:
    """One unit beyond the configured limit is rejected."""
    policy = HTTPRequestPolicy()
    check = getattr(policy, method_name)

    with pytest.raises(AuthorizationError, match="limit"):
        check(maximum + 1)


@pytest.mark.parametrize(
    "method_name",
    [
        "require_request_header_size",
        "require_response_header_size",
        "require_response_body_size",
        "require_redirect_count",
    ],
)
def test_negative_runtime_values_rejected(
    method_name: str,
) -> None:
    """Negative sizes and redirect counts fail closed."""
    policy = HTTPRequestPolicy()
    check = getattr(policy, method_name)

    with pytest.raises(AuthorizationError, match="limit"):
        check(-1)


@pytest.mark.parametrize(
    "invalid",
    [True, False, 1.5, "5", None],
)
@pytest.mark.parametrize(
    "method_name",
    [
        "require_request_header_size",
        "require_response_header_size",
        "require_response_body_size",
        "require_redirect_count",
    ],
)
def test_invalid_runtime_value_types(
    method_name: str,
    invalid: object,
) -> None:
    """Runtime limits reject booleans and nonintegers."""
    policy = HTTPRequestPolicy()
    check = getattr(policy, method_name)

    with pytest.raises(TypeError, match="integer"):
        check(invalid)


def test_zero_body_limit() -> None:
    """A zero-body policy permits no response body bytes."""
    policy = HTTPRequestPolicy(max_response_body_bytes=0)

    policy.require_response_body_size(0)

    with pytest.raises(AuthorizationError):
        policy.require_response_body_size(1)


def test_zero_redirect_limit() -> None:
    """A zero-redirect policy rejects the first redirect."""
    policy = HTTPRequestPolicy(max_redirects=0)

    policy.require_redirect_count(0)

    with pytest.raises(AuthorizationError):
        policy.require_redirect_count(1)


def test_custom_limits_are_enforced() -> None:
    """Runtime checks use configured limits, not defaults."""
    policy = HTTPRequestPolicy(
        max_request_header_bytes=1024,
        max_response_header_bytes=2048,
        max_response_body_bytes=128,
        max_redirects=2,
    )

    policy.require_request_header_size(1024)
    policy.require_response_header_size(2048)
    policy.require_response_body_size(128)
    policy.require_redirect_count(2)

    with pytest.raises(AuthorizationError):
        policy.require_request_header_size(1025)

    with pytest.raises(AuthorizationError):
        policy.require_response_header_size(2049)

    with pytest.raises(AuthorizationError):
        policy.require_response_body_size(129)

    with pytest.raises(AuthorizationError):
        policy.require_redirect_count(3)


def test_policy_is_immutable() -> None:
    """Policy fields cannot be reassigned after construction."""
    policy = HTTPRequestPolicy()

    with pytest.raises(FrozenInstanceError):
        policy.max_redirects = 10  # type: ignore[misc]


def test_policy_configuration_is_instance_specific() -> None:
    """Different policies do not share mutable configuration."""
    first = HTTPRequestPolicy(
        allowed_methods=("GET",),
        max_redirects=0,
    )
    second = HTTPRequestPolicy()

    assert first.allowed_methods == ("GET",)
    assert first.max_redirects == 0
    assert second.allowed_methods == ("GET", "HEAD")
    assert second.max_redirects == 5
