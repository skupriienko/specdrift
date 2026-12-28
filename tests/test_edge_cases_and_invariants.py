"""Repository hygiene, licensing, and English-Only / Zero-Leakage invariant tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

from specdrift.drift_engine import SpecDriftEngine
from specdrift.models import DriftKind

REPO_ROOT = Path(__file__).resolve().parent.parent
CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
FORBIDDEN_INTERNAL_TOKENS = (
    "domain:business",
    "TOK" + "QOR",
    "tok" + "qor",
    "Portfolio Rank",
    "Prototype #",
    "MCDA",
    "Swarm Run",
    "Trojan-Horse",
    "Founder Stack",
    "B" + "WI",
    "Ideality",
    "Code Nodes",
)


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    skip_dirs = {".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "target", "__pycache__"}
    for path in REPO_ROOT.rglob("*"):
        if any(part in skip_dirs or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.is_file() and path.suffix in {
            ".py",
            ".rs",
            ".toml",
            ".md",
            ".yaml",
            ".yml",
            ".json",
            ".txt",
            "",
        }:
            files.append(path)
    return files


def test_repository_is_strictly_english_only_with_zero_internal_leakage() -> None:
    self_path = Path(__file__).resolve()
    for file_path in _iter_repo_text_files():
        content = file_path.read_text(encoding="utf-8")
        assert not CYRILLIC_RE.search(content), f"Cyrillic text found in {file_path}"
        if file_path.resolve() == self_path:
            continue
        for token in FORBIDDEN_INTERNAL_TOKENS:
            assert token not in content, f"Forbidden internal token {token!r} found in {file_path}"


def test_packaging_and_dual_contour_license_files_present() -> None:
    assert (REPO_ROOT / "src" / "specdrift" / "py.typed").is_file()
    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text

    commercial_text = (REPO_ROOT / "LICENSE-COMMERCIAL.md").read_text(encoding="utf-8")
    assert "Common Paper Software License Agreement" in commercial_text
    assert "200" in commercial_text
    assert "$59.00" in commercial_text
    assert "$129.00" in commercial_text
    assert '"AS IS"' in commercial_text


def test_empty_inputs_and_invalid_openapi_json_handled_gracefully() -> None:
    engine = SpecDriftEngine()
    empty_report = engine.scan(code="", filename="empty.py")
    assert empty_report.findings == ()
    assert empty_report.drift_score == 0.0

    bad_json_report = engine.scan(code="", filename="empty.py", openapi_doc="{not-valid-json")
    assert any(f.kind == DriftKind.SYNTAX_WARNING for f in bad_json_report.findings)


def test_hidden_unicode_detection_in_code_and_spec() -> None:
    engine = SpecDriftEngine()
    code = "from fastapi import FastAPI\napp = FastAPI()\n# \u200bzero-width\n"
    report = engine.scan(code=code, filename="app.py")
    assert any(f.kind == DriftKind.HIDDEN_UNICODE for f in report.findings)


def test_flask_api_route_and_multiple_methods() -> None:
    code = """
from flask import Flask
app = Flask(__name__)

@app.route("/items", methods=["GET", "POST"])
def items() -> str:
    return "ok"
"""
    openapi_doc = json.dumps(
        {
            "openapi": "3.1.0",
            "info": {"title": "Flask", "version": "1.0.0"},
            "paths": {"/items": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
    )
    report = SpecDriftEngine().scan(code=code, filename="flask_app.py", openapi_doc=openapi_doc)
    assert any(f.kind == DriftKind.UNDOCUMENTED_ROUTE and f.method == "POST" for f in report.findings)
