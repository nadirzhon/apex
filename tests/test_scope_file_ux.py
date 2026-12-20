"""Friendly scope-file errors and `apex init` — offline, tmp_path only.

The gate itself (assert_ready / in_scope_target) is not changed by this feature;
the tests below also pin that a freshly generated template is still refused.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path

import pytest

from apex import cli
from apex.scope import (
    REQUIRED_FIELDS,
    Scope,
    ScopeFileError,
    ScopeFileNotFoundError,
    scope_template,
    write_template,
)


@pytest.fixture
def no_network(monkeypatch):
    """Any attempt to open a connection fails the test."""
    def _blocked(*_a, **_kw):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _write(p: Path, text: str) -> Path:
    p.write_text(text, encoding="utf-8")
    return p


# ── friendly load errors ───────────────────────────────────────────────────
def test_missing_file_names_absolute_path_cwd_and_init(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ScopeFileNotFoundError) as ei:
        Scope.load("program.json")
    msg = str(ei.value)
    assert str((tmp_path / "program.json").resolve()) in msg
    assert str(Path.cwd()) in msg
    assert "pwd" in msg
    assert "apex init program.json" in msg
    # stays compatible with callers catching the old exception types
    assert isinstance(ei.value, FileNotFoundError)
    assert isinstance(ei.value, ValueError)


def test_invalid_json_reports_line_column_and_excerpt(tmp_path):
    p = _write(tmp_path / "bad.json",
               '{\n  "program": "X",\n  "authorized": true,\n  "in_scope": ["a.example",]\n}\n')
    with pytest.raises(ScopeFileError) as ei:
        Scope.load(p)
    msg = str(ei.value)
    assert "строка 4, столбец 27" in msg
    assert str(p.resolve()) in msg
    lines = msg.splitlines()
    code_idx = next(i for i, ln in enumerate(lines) if '"in_scope": ["a.example",]' in ln)
    caret = lines[code_idx + 1]
    # the caret points at the offending trailing comma
    assert lines[code_idx][caret.index("^")] == ","


def test_invalid_json_long_line_is_windowed(tmp_path):
    p = _write(tmp_path / "long.json", '{"program": "' + "x" * 500 + '" "authorized": true}')
    with pytest.raises(ScopeFileError) as ei:
        Scope.load(p)
    excerpt = [ln for ln in str(ei.value).splitlines() if ln.startswith("    ")]
    assert excerpt and all(len(ln) <= 130 for ln in excerpt)
    assert excerpt[0][excerpt[1].index("^")] == '"'


def test_empty_file_is_reported_as_empty(tmp_path):
    p = _write(tmp_path / "empty.json", "  \n")
    with pytest.raises(ScopeFileError, match="пуст"):
        Scope.load(p)


@pytest.mark.parametrize("body,word", [("[]", "список"), ('"x"', "строка"), ("null", "null"), ("3", "число")])
def test_top_level_must_be_object(tmp_path, body, word):
    p = _write(tmp_path / "s.json", body)
    with pytest.raises(ScopeFileError, match="JSON-объект") as ei:
        Scope.load(p)
    assert word in str(ei.value)


@pytest.mark.parametrize("field", REQUIRED_FIELDS)
def test_missing_required_field_is_named(tmp_path, field):
    data = {"program": "X", "authorized": True, "in_scope": ["a.example"]}
    del data[field]
    p = _write(tmp_path / "s.json", json.dumps(data))
    with pytest.raises(ScopeFileError) as ei:
        Scope.load(p)
    msg = str(ei.value)
    assert f'нет обязательного поля "{field}"' in msg
    others = [f for f in REQUIRED_FIELDS if f != field]
    assert all(f'"{o}"' not in msg.splitlines()[0] for o in others)


def test_all_missing_fields_listed_at_once(tmp_path):
    p = _write(tmp_path / "s.json", "{}")
    with pytest.raises(ScopeFileError) as ei:
        Scope.load(p)
    first = str(ei.value).splitlines()[0]
    assert "обязательных полей" in first
    assert '"authorized"' in first and '"in_scope"' in first


def test_null_required_field_counts_as_missing(tmp_path):
    p = _write(tmp_path / "s.json", '{"authorized": true, "in_scope": null}')
    with pytest.raises(ScopeFileError, match='"in_scope"'):
        Scope.load(p)


def test_directory_instead_of_file(tmp_path):
    with pytest.raises(ScopeFileError, match="папка"):
        Scope.load(tmp_path)


def test_non_utf8_file(tmp_path):
    p = tmp_path / "s.json"
    p.write_bytes(b'{"program": "\xff\xfe", "authorized": true, "in_scope": []}')
    with pytest.raises(ScopeFileError, match="UTF-8"):
        Scope.load(p)


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="chmod 000 is not enforced for root / on Windows")
def test_unreadable_file_is_not_reported_as_gate_refusal(tmp_path, capsys):
    p = _write(tmp_path / "s.json", '{"authorized": true, "in_scope": ["a.example"]}')
    p.chmod(0)
    try:
        rc = cli.main(["--scope", str(p), "scope"])
    finally:
        p.chmod(0o600)
    err = capsys.readouterr().err
    assert rc == 2
    assert "не удалось прочитать" in err
    assert "ОТКАЗ ГЕЙТА" not in err


def test_valid_file_loads_exactly_as_before(tmp_path):
    p = _write(tmp_path / "s.json", json.dumps({
        "program": "P", "authorized": True, "rate_limit_rps": 1,
        "in_scope": [" *.Example.com "], "out_of_scope": ["Blog.example.com"],
    }))
    s = Scope.load(p)
    assert s.authorized is True
    assert s.in_scope == ["*.example.com"]
    assert s.out_of_scope == ["blog.example.com"]
    assert s.rate_limit_rps == 1.0
    assert s.in_scope_target("https://api.example.com/x")
    assert not s.in_scope_target("https://blog.example.com/")


def test_explicit_authorized_false_still_loads_and_gate_refuses(tmp_path):
    p = _write(tmp_path / "s.json", '{"authorized": false, "in_scope": ["a.example"]}')
    s = Scope.load(p)
    with pytest.raises(PermissionError, match="authorized:true"):
        s.assert_ready(True)


# ── apex init ──────────────────────────────────────────────────────────────
def test_template_is_safe_by_default():
    t = scope_template()
    assert t["authorized"] is False
    for f in REQUIRED_FIELDS:
        assert f in t
    for host in t["in_scope"] + t["out_of_scope"]:
        assert host.endswith(".example")  # RFC 2606 reserved TLD, never resolves
    assert any(k.startswith("_comment") for k in t)
    assert "_comment_in_scope" in t and "_comment_authorized" in t


def test_written_template_loads_but_gate_and_scope_stay_closed(tmp_path):
    p = write_template(tmp_path / "program.json")
    s = Scope.load(p)
    assert s.authorized is False
    with pytest.raises(PermissionError):
        s.assert_ready(True)
    assert not s.in_scope_target("https://hackerone.com/")
    assert s.in_scope_target("https://api.target.example/")
    assert not s.in_scope_target("https://blog.target.example/")


def test_write_template_never_overwrites(tmp_path):
    p = tmp_path / "program.json"
    p.write_text("OWNER DATA", encoding="utf-8")
    with pytest.raises(ScopeFileError, match="уже существует") as ei:
        write_template(p)
    assert "apex init" in str(ei.value)
    assert p.read_text(encoding="utf-8") == "OWNER DATA"


@pytest.mark.skipif(not hasattr(os, "symlink") or sys.platform == "win32", reason="needs symlinks")
def test_write_template_does_not_follow_dangling_symlink(tmp_path):
    victim = tmp_path / "elsewhere.json"
    link = tmp_path / "program.json"
    link.symlink_to(victim)
    with pytest.raises(ScopeFileError, match="уже существует"):
        write_template(link)
    assert not victim.exists()


def test_write_template_missing_parent_dir(tmp_path):
    with pytest.raises(ScopeFileError, match="папка для файла не существует"):
        write_template(tmp_path / "nope" / "program.json")
    assert not (tmp_path / "nope").exists()


def test_cli_init_default_path_and_instructions(tmp_path, monkeypatch, capsys, no_network):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init"]) == 0
    out = capsys.readouterr().out
    created = tmp_path / "program.json"
    assert created.is_file()
    assert str(created.resolve()) in out
    assert "in_scope" in out and "out_of_scope" in out and "authorized" in out
    assert "HackerOne" in out and "Bugcrowd" in out
    assert "apex --scope program.json scope" in out
    json.loads(created.read_text(encoding="utf-8"))  # valid JSON


def test_cli_init_explicit_path_and_scope_flag(tmp_path, monkeypatch, capsys, no_network):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init", "acme.json"]) == 0
    assert (tmp_path / "acme.json").is_file()
    assert cli.main(["--scope", "other.json", "init"]) == 0
    assert (tmp_path / "other.json").is_file()
    assert not (tmp_path / "program.json").exists()


def test_cli_init_refuses_existing_file(tmp_path, monkeypatch, capsys, no_network):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "program.json").write_text("{}", encoding="utf-8")
    assert cli.main(["init"]) == 2
    err = capsys.readouterr().err
    assert "уже существует" in err and "другой путь" in err
    assert (tmp_path / "program.json").read_text(encoding="utf-8") == "{}"


def test_cli_missing_scope_message(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scope"]) == 2
    err = capsys.readouterr().err
    assert "Errno" not in err
    assert "scope-файл не найден" in err
    assert str(tmp_path.resolve()) in err
    assert "apex init" in err


def test_cli_run_on_fresh_template_is_refused_without_traffic(tmp_path, monkeypatch, capsys, no_network):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init"]) == 0
    # even with the operator flag, authorized:false in the template blocks the run
    assert cli.main(["--i-am-authorized", "run"]) == 3
    assert "ОТКАЗ ГЕЙТА" in capsys.readouterr().err
