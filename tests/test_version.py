"""Every manifest carries the version of the package, so a release can not name two versions."""
import json
import re
from pathlib import Path

import pytest

from auth_sentinel import __version__

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("name", ["plugin.json", "kiro.json", "hermes.json", "app.json"])
def test_manifest_version_matches_the_package(name):
    assert json.loads((ROOT / name).read_text(encoding="utf-8"))["version"] == __version__


def test_skill_version_matches_the_package():
    text = (ROOT / "skills" / "auth-sentinel" / "SKILL.md").read_text(encoding="utf-8")
    assert re.search(r"^version: (\S+)", text, re.M).group(1) == __version__
