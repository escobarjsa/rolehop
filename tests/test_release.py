"""Release consistency: every place that names the version agrees, so a tag never ships stale install examples."""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

import rolehop

ROOT = Path(__file__).resolve().parent.parent
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
INSTALL_DOCS = ["README.md", "docs/getting-started/installation.md", "docs/reference/migrating-from-awsorg.md"]


def test_package_version_matches_pyproject():
    assert rolehop.__version__ == VERSION


def test_lockfile_version_matches_pyproject():
    lock = (ROOT / "uv.lock").read_text()
    found = re.search(r'\[\[package\]\]\nname = "rolehop"\nversion = "([^"]+)"', lock)
    assert found and found.group(1) == VERSION


def test_install_examples_use_the_current_version():
    for name in INSTALL_DOCS:
        text = (ROOT / name).read_text()
        named = set(re.findall(r"releases/download/v([\d.]+)/|rolehop-([\d.]+)-py3|rolehop@v([\d.]+)", text))
        versions = {v for group in named for v in group if v}
        assert versions == {VERSION}, f"{name}: {sorted(versions)} != {VERSION}"


def test_changelog_has_a_section_for_the_version():
    assert re.search(rf"^## \[{re.escape(VERSION)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", (ROOT / "CHANGELOG.md").read_text(), re.M)
