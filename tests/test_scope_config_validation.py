import json

import pytest

from apex.scope import Scope


def write_scope(tmp_path, **overrides):
    data = {"in_scope": ["example.com"], **overrides}
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("authorized", [None, False, "false", 1])
def test_authorized_field_is_optional_and_ignored(tmp_path, authorized):
    path = write_scope(tmp_path, authorized=authorized)

    scope = Scope.load(path)

    assert scope.in_scope == ["example.com"]
    scope.assert_ready()


def test_scope_can_be_loaded_without_authorization_fields(tmp_path):
    scope = Scope.load(write_scope(tmp_path, program="Example"))

    assert scope.program == "Example"
    assert scope.in_scope_target("https://example.com")
