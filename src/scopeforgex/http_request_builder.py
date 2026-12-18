
"""Construct bounded HTTP/1.1 requests without network operations.

This module serializes a deliberately restricted request format:
GET or HEAD, an origin-form request target, and a Host header.

It does not resolve DNS, authorize destinations, open sockets,
negotiate TLS, or transmit requests. Callers must use the existing
authorization, connection-planning, and execution boundaries.
"""

from ipaddress import IPv6Address, ip_address

from scopeforgex.authorization import AuthorizationError
from scopeforgex.http_request_policy import HTTPRequestPolicy


def build_http_request(
    *,
    method: str,
    hostname: str,
    port: int,
    path_and_query: str,
    policy: HTTPRequestPolicy,
) -> bytes:
    """Build a minimal HTTP/1.1 request subject to policy limits.

    Custom headers and request bodies are intentionally unsupported.
    The returned bytes are not permission to transmit the request.
    """
    if not isinstance(policy, HTTPRequestPolicy):
        raise TypeError("policy must be an HTTPRequestPolicy")

    policy.require_method(method)

    if not isinstance(hostname, str):
        raise TypeError("hostname must be a string")

    if not hostname or not hostname.isascii():
        raise AuthorizationError("invalid HTTP Host value")

    if any(
        character in hostname
        for character in "\r\n\t /\\@?#[]"
    ):
        raise AuthorizationError("invalid HTTP Host value")

    if any(
        ord(character) < 33 or ord(character) > 126
        for character in hostname
    ):
        raise AuthorizationError("invalid HTTP Host value")

    if type(port) is not int:
        raise TypeError("port must be an integer")

    if not 1 <= port <= 65535:
        raise AuthorizationError("invalid HTTP destination port")

    if not isinstance(path_and_query, str):
        raise TypeError("path_and_query must be a string")

    if (
        not path_and_query.startswith("/")
        or path_and_query.startswith("//")
    ):
        raise AuthorizationError("invalid HTTP request target")

    if "#" in path_and_query:
        raise AuthorizationError(
            "HTTP request target cannot contain a fragment"
        )

    try:
        target_bytes = path_and_query.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AuthorizationError(
            "HTTP request target must be ASCII"
        ) from exc

    if any(byte < 33 or byte > 126 for byte in target_bytes):
        raise AuthorizationError(
            "unsafe character in HTTP request target"
        )

    if b"\\" in target_bytes:
        raise AuthorizationError(
            "backslash in HTTP request target"
        )

    if ":" in hostname:
        try:
            parsed_ipv6 = IPv6Address(hostname)
        except ValueError as exc:
            raise AuthorizationError(
                "invalid HTTP Host value"
            ) from exc

        if parsed_ipv6.scope_id is not None:
            raise AuthorizationError(
                "IPv6 zone identifiers are not supported"
            )

        host_value = f"[{parsed_ipv6.compressed}]"

    else:
        try:
            parsed_address = ip_address(hostname)
        except ValueError:
            if hostname.endswith(".") or ".." in hostname:
                raise AuthorizationError(
                    "invalid HTTP Host value"
                ) from None

            labels = hostname.split(".")

            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(
                    character.isascii()
                    and (
                        character.isalnum()
                        or character == "-"
                    )
                    for character in label
                )
                for label in labels
            ):
                raise AuthorizationError(
                    "invalid HTTP Host value"
                ) from None

            if len(hostname) > 253:
                raise AuthorizationError(
                    "HTTP Host value is too long"
                )

            host_value = hostname

        else:
            if isinstance(parsed_address, IPv6Address):
                raise AuthorizationError(
                    "invalid HTTP Host value"
                )

            host_value = str(parsed_address)

    if port not in (80, 443):
        host_value = f"{host_value}:{port}"

    request = (
        f"{method} {path_and_query} HTTP/1.1\r\n"
        f"Host: {host_value}\r\n"
        "Connection: close\r\n"
        "Accept-Encoding: identity\r\n"
        "\r\n"
    ).encode("ascii")

    policy.require_request_header_size(len(request))

    return request
