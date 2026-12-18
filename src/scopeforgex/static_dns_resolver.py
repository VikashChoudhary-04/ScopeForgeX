
"""Deterministic DNS resolver for offline testing and development.

This resolver returns only explicitly configured DNS records.
It never queries system DNS, accesses the network, or falls back
to another resolver.

Static records are test fixtures, not authenticated DNS evidence.
All results must still pass the existing authorization boundaries.
"""

from dataclasses import dataclass
from ipaddress import ip_address

from scopeforgex.authorization import AuthorizationError


@dataclass(frozen=True, slots=True)
class StaticDNSRecord:
    """A hostname and its configured IPv4 or IPv6 address literals."""

    hostname: str
    addresses: tuple[str, ...]

    def __post_init__(self) -> None:
        """Validate a deterministic DNS record."""
        if not isinstance(self.hostname, str):
            raise TypeError("hostname must be a string")

        if (
            not self.hostname
            or self.hostname != self.hostname.strip()
            or any(character.isspace() for character in self.hostname)
        ):
            raise ValueError("invalid static DNS hostname")

        if not self.hostname.isascii():
            raise ValueError("static DNS hostname must be ASCII")

        if not isinstance(self.addresses, tuple):
            raise TypeError("addresses must be a tuple")

        if not self.addresses:
            raise ValueError(
                "static DNS record requires at least one address"
            )

        seen: set[str] = set()

        for address in self.addresses:
            if not isinstance(address, str):
                raise TypeError(
                    "static DNS addresses must be strings"
                )

            if address != address.strip():
                raise ValueError(
                    "static DNS addresses cannot contain surrounding whitespace"
                )

            try:
                parsed = ip_address(address)
            except ValueError as exc:
                raise ValueError(
                    "invalid static DNS IP address"
                ) from exc

            canonical = str(parsed)

            if canonical in seen:
                raise ValueError(
                    "duplicate static DNS IP address"
                )

            seen.add(canonical)


@dataclass(frozen=True, slots=True)
class StaticDNSResolver:
    """Resolve hostnames using only an immutable collection of records."""

    records: tuple[StaticDNSRecord, ...]

    def __post_init__(self) -> None:
        """Validate records and reject ambiguous hostname mappings."""
        if not isinstance(self.records, tuple):
            raise TypeError("records must be a tuple")

        seen: set[str] = set()

        for record in self.records:
            if not isinstance(record, StaticDNSRecord):
                raise TypeError(
                    "records must contain StaticDNSRecord instances"
                )

            hostname = record.hostname.lower()

            if hostname in seen:
                raise ValueError(
                    "duplicate static DNS hostname"
                )

            seen.add(hostname)

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Return configured IP literals without performing DNS I/O."""
        if not isinstance(hostname, str):
            raise TypeError("hostname must be a string")

        for record in self.records:
            if record.hostname.lower() == hostname.lower():
                return record.addresses

        raise AuthorizationError(
            "hostname is absent from static DNS records"
        )
