"""Tests for CLI commands."""

import os
import tempfile

from click.testing import CliRunner

from ad_auditor.cli import main


def test_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "1.0.0" in result.output


def test_demo_command():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmpdir:
        output = os.path.join(tmpdir, "report.html")
        result = runner.invoke(main, ["demo", "-o", output])
        assert result.exit_code == 0
        assert os.path.exists(output)
        assert "HTML report saved" in result.output


def test_demo_has_findings():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmpdir:
        output = os.path.join(tmpdir, "report.html")
        result = runner.invoke(main, ["demo", "-o", output])
        assert "Critical" in result.output or "High" in result.output


def test_quick_command():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmpdir:
        output = os.path.join(tmpdir, "quick.html")
        result = runner.invoke(main, [
            "quick", "--server", "dc01.corp.test", "-o", output,
        ])
        assert result.exit_code == 0
        assert os.path.exists(output)
