
"""Command-line interface for ScopeForgeX."""

import argparse
from collections.abc import Sequence

from scopeforgex import __version__


def main(argv: Sequence[str] | None = None) -> int:
    """Run the ScopeForgeX command-line interface."""
    parser = argparse.ArgumentParser(
        prog="scopeforgex",
        description=(
            "ScopeForgeX: authorized cybersecurity assessment "
            "automation (early development)."
        ),
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"ScopeForgeX {__version__}",
    )

    parser.parse_args(argv)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
