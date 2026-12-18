
"""Tests for the ScopeForgeX command-line interface."""

import shutil
import subprocess
import sys

import pytest

from scopeforgex import __version__
from scopeforgex.cli import main


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    """The CLI reports the package version."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    assert exc_info.value.code == 0

    output = capsys.readouterr()
    assert output.out.strip() == f"ScopeForgeX {__version__}"
    assert output.err == ""


def test_cli_help(capsys: pytest.CaptureFixture[str]) -> None:
    """The CLI provides usage information."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])

    assert exc_info.value.code == 0

    output = capsys.readouterr()
    assert "usage: scopeforgex" in output.out
    assert "--version" in output.out
    assert output.err == ""


def test_cli_without_arguments(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The initial CLI displays help when no arguments are given."""
    exit_code = main([])

    assert exit_code == 0

    output = capsys.readouterr()
    assert "usage: scopeforgex" in output.out
    assert output.err == ""


def test_cli_rejects_unknown_arguments(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unknown arguments produce a standard parsing error."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--unknown-option"])

    assert exc_info.value.code == 2

    output = capsys.readouterr()
    assert output.out == ""
    assert "unrecognized arguments: --unknown-option" in output.err


def test_installed_cli_version() -> None:
    """The Python module reports the package version."""
    result = subprocess.run(
        [sys.executable, "-m", "scopeforgex.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == f"ScopeForgeX {__version__}"
    assert result.stderr == ""


def test_installed_console_script() -> None:
    """The installed console-script executable works correctly."""
    executable = shutil.which("scopeforgex")

    assert executable is not None, (
        "The scopeforgex executable was not found. "
        "Install the package with pip install -e '.[dev]'."
    )

    result = subprocess.run(
        [executable, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == f"ScopeForgeX {__version__}"
    assert result.stderr == ""
