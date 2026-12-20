import json

import pytest

from apex.scope import Scope


def write_scope(tmp_path, **overrides):
    data = {"authorized": True, "in_scope": ["example.com"], **overrides}
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("value", [0, -1, float("inf"), float("-inf"), float("nan"), True, "2"])
def test_load_rejects_invalid_rate_limit(tmp_path, value):
    path = write_scope(tmp_path, rate_limit_rps=value)

    with pytest.raises(ValueError, match="rate_limit_rps"):
        Scope.load(path)


@pytest.mark.parametrize("key", ["in_scope", "out_of_scope"])
@pytest.mark.parametrize("value", ["example.com", [""], [None], ["example.com", 1]])
def test_load_rejects_invalid_pattern_lists(tmp_path, key, value):
    path = write_scope(tmp_path, **{key: value})

    with pytest.raises(ValueError, match=key):
        Scope.load(path)


def test_load_accepts_valid_scope_and_keeps_explicit_false(tmp_path):
    path = write_scope(
        tmp_path,
        rate_limit_rps=1.5,
        in_scope=[" Example.com "],
        out_of_scope=["admin.example.com"],
    )

    scope = Scope.load(path)

    assert scope.rate_limit_rps == 1.5
    assert scope.in_scope == ["example.com"]
    assert scope.out_of_scope == ["admin.example.com"]

@pytest.mark.parametrize("authorized", [None, False, "false", 1])
def test_authorized_field_is_not_required(tmp_path, authorized):
    path = write_scope(tmp_path, authorized=authorized)
    scope = Scope.load(path)
    scope.assert_ready()
