
"""Immutable HTTP request policy for controlled assessment workflows.

This module defines request-method and resource limits without
performing DNS resolution, opening sockets, or sending requests.

The policy is not an HTTP client and does not enforce limits by
itself. Future transport implementations must enforce every limit
during actual network execution.

Only GET and HEAD are supported by this initial read-only policy.
Even read-only HTTP methods can trigger server-side effects.
"""

from dataclasses import dataclass

from scopeforgex.authorization import AuthorizationError


@dataclass(frozen=True, slots=True)
class HTTPRequestPolicy:
    """Define permitted HTTP methods and bounded resource usage."""

    allowed_methods: tuple[str, ...] = ("GET", "HEAD")
    max_request_header_bytes: int = 8192
    max_response_header_bytes: int = 16384
    max_response_body_bytes: int = 1048576
    max_redirects: int = 5

    def __post_init__(self) -> None:
        """Validate all configured request restrictions."""
        if not isinstance(self.allowed_methods, tuple):
            raise TypeError("allowed_methods must be a tuple")

        if not self.allowed_methods:
            raise ValueError(
                "at least one HTTP method must be authorized"
            )

        if len(self.allowed_methods) > 2:
            raise ValueError(
                "too many authorized HTTP methods"
            )

        seen: set[str] = set()

        for method in self.allowed_methods:
            if not isinstance(method, str):
                raise TypeError(
                    "HTTP methods must be strings"
                )

            if method not in ("GET", "HEAD"):
                raise ValueError(
                    "only GET and HEAD are supported"
                )

            if method in seen:
                raise ValueError(
                    "duplicate authorized HTTP method"
                )

            seen.add(method)

        self._validate_integer_limit(
            "max_request_header_bytes",
            self.max_request_header_bytes,
            1024,
            65536,
        )
        self._validate_integer_limit(
            "max_response_header_bytes",
            self.max_response_header_bytes,
            1024,
            131072,
        )
        self._validate_integer_limit(
            "max_response_body_bytes",
            self.max_response_body_bytes,
            0,
            16777216,
        )
        self._validate_integer_limit(
            "max_redirects",
            self.max_redirects,
            0,
            20,
        )

    @staticmethod
    def _validate_integer_limit(
        name: str,
        value: int,
        minimum: int,
        maximum: int,
    ) -> None:
        """Reject invalid or unbounded resource-limit values."""
        if type(value) is not int:
            raise TypeError(
                f"{name} must be an integer"
            )

        if not minimum <= value <= maximum:
            raise ValueError(
                f"{name} must be between {minimum} and {maximum}"
            )

    def permits_method(self, method: str) -> bool:
        """Check whether an HTTP method is explicitly permitted."""
        return (
            isinstance(method, str)
            and method in self.allowed_methods
        )

    def require_method(self, method: str) -> None:
        """Reject HTTP methods outside the configured allowlist."""
        if not self.permits_method(method):
            raise AuthorizationError(
                "HTTP method is not explicitly authorized"
            )

    def require_request_header_size(self, size: int) -> None:
        """Reject oversized outbound HTTP request headers."""
        self._require_size(
            size,
            self.max_request_header_bytes,
            "HTTP request headers",
        )

    def require_response_header_size(self, size: int) -> None:
        """Reject oversized inbound HTTP response headers."""
        self._require_size(
            size,
            self.max_response_header_bytes,
            "HTTP response headers",
        )

    def require_response_body_size(self, size: int) -> None:
        """Reject oversized inbound HTTP response bodies."""
        self._require_size(
            size,
            self.max_response_body_bytes,
            "HTTP response body",
        )

    def require_redirect_count(self, count: int) -> None:
        """Reject redirect counts beyond the configured limit."""
        self._require_size(
            count,
            self.max_redirects,
            "HTTP redirect count",
        )

    @staticmethod
    def _require_size(
        size: int,
        maximum: int,
        description: str,
    ) -> None:
        """Validate a nonnegative size or count against its limit."""
        if type(size) is not int:
            raise TypeError(
                f"{description} size or count must be an integer"
            )

        if size < 0 or size > maximum:
            raise AuthorizationError(
                f"{description} exceeds its authorized limit"
            )
