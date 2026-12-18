
"""Tests for the ScopeForgeX package foundation."""

from importlib.metadata import PackageNotFoundError, version

import scopeforgex


def test_package_version() -> None:
    """The package exposes the expected initial version."""
    assert scopeforgex.__version__ == "0.1.0"


def test_distribution_version_matches_package() -> None:
    """Installed distribution metadata matches the package version."""
    try:
        installed_version = version("scopeforgex")
    except PackageNotFoundError:
        raise AssertionError(
            "ScopeForgeX must be installed before running this test."
        ) from None

    assert installed_version == scopeforgex.__version__


def test_public_exports() -> None:
    """The initial public API exposes only the version identifier."""
    assert scopeforgex.__all__ == ["__version__"]
