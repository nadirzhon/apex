"""Scope-файл: строгие типы полей authorized / in_scope / out_of_scope (офлайн)."""
from __future__ import annotations

import json

import pytest

from apex.scope import Scope

BASE = {
    "program": "Example VDP",
    "authorized": True,
    "in_scope": ["*.a.example"],
    "out_of_scope": ["blog.a.example"],
}


def _write(tmp_path, **overrides):
    data = dict(BASE)
    data.update(overrides)
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# ── authorized ─────────────────────────────────────────────────────────────

def test_string_false_is_not_authorization(tmp_path):
    path = _write(tmp_path, authorized="false")
    with pytest.raises(ValueError) as exc:
        Scope.load(path)
    msg = str(exc.value)
    assert '"authorized"' in msg
    assert '"false"' in msg
    assert "true или false" in msg


@pytest.mark.parametrize("value", ["true", "yes", 1, 0, None, [], [True], {}])
def test_non_boolean_authorized_rejected(tmp_path, value):
    with pytest.raises(ValueError, match='"authorized"'):
        Scope.load(_write(tmp_path, authorized=value))


def test_boolean_authorized_parses_as_before(tmp_path):
    assert Scope.load(_write(tmp_path, authorized=True)).authorized is True
    scope = Scope.load(_write(tmp_path, authorized=False))
    assert scope.authorized is False
    with pytest.raises(PermissionError, match="authorized"):
        scope.assert_ready(True)


def test_missing_authorized_is_rejected_at_load(tmp_path):
    # authorized — обязательное поле (REQUIRED_FIELDS): отсутствие больше не
    # молча становится false, а отклоняется явной ошибкой при загрузке.
    data = {k: v for k, v in BASE.items() if k != "authorized"}
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="authorized"):
        Scope.load(path)


# ── in_scope / out_of_scope ────────────────────────────────────────────────

def test_out_of_scope_string_is_error_not_silent_char_split(tmp_path):
    path = _write(tmp_path, out_of_scope="blog.a.example")
    with pytest.raises(ValueError) as exc:
        Scope.load(path)
    msg = str(exc.value)
    assert '"out_of_scope"' in msg
    assert "списком строк" in msg
    assert "str" in msg and "blog.a.example" in msg


def test_in_scope_string_is_error(tmp_path):
    with pytest.raises(ValueError, match='"in_scope"'):
        Scope.load(_write(tmp_path, in_scope="*.a.example"))


@pytest.mark.parametrize("field_name", ["in_scope", "out_of_scope"])
@pytest.mark.parametrize("value", [None, 5, {"host": "a.example"}, ["a.example", 7], ["a.example", None],
                                   [["nested.a.example"]]])
def test_pattern_fields_require_list_of_strings(tmp_path, field_name, value):
    with pytest.raises(ValueError, match=f'"{field_name}"'):
        Scope.load(_write(tmp_path, **{field_name: value}))


def test_valid_lists_parse_and_exclude_as_before(tmp_path):
    scope = Scope.load(_write(tmp_path, in_scope=[" *.A.example "], out_of_scope=["Blog.A.Example"]))
    assert scope.in_scope == ["*.a.example"]
    assert scope.out_of_scope == ["blog.a.example"]
    assert scope.in_scope_target("https://api.a.example/x")
    assert not scope.in_scope_target("https://blog.a.example/")
    with pytest.raises(PermissionError):
        scope.guard("blog.a.example")


def test_missing_in_scope_is_rejected_at_load(tmp_path):
    # in_scope — тоже обязательное поле; out_of_scope необязательно и
    # по-прежнему по умолчанию пуст.
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"program": "p", "authorized": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="in_scope"):
        Scope.load(path)


def test_missing_out_of_scope_defaults_to_empty(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps({"program": "p", "authorized": True, "in_scope": ["*.a.example"]}),
        encoding="utf-8",
    )
    scope = Scope.load(path)
    assert scope.out_of_scope == []


def test_top_level_must_be_object(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(["*.a.example"]), encoding="utf-8")
    with pytest.raises(ValueError, match="JSON-объект"):
        Scope.load(path)
