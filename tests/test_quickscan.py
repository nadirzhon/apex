"""`apex quickscan` — своя инфраструктура: scope, подтверждение, профиль deep. Без сети.

Реальные агенты подменяются заглушками с теми же именами, поэтому проверяется
настоящая цепочка CLI → orchestrate → гейты → report без единого запроса.
"""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from apex import cli
from apex import orchestrator as orch_mod
from apex import quickscan as qs
from apex.models import Finding
from apex.orchestrator import AgentSpec, Orchestrator

DEEP = ["recon", "web", "webvuln", "nuclei", "quality"]


@pytest.fixture
def fake_agents(monkeypatch):
    """Подменяет builtin_orchestrator агентами-заглушками; возвращает журнал вызовов."""
    log: dict = {"calls": [], "contexts": []}

    def factory() -> Orchestrator:
        o = Orchestrator()
        for name in ("recon", "web", "secrets", "go-recon", "webvuln", "nuclei", "quality"):
            def runner(c, _name=name):
                log["calls"].append(_name)
                log["contexts"].append(c)
                if _name == "nuclei":
                    c.store.add_finding(Finding(title="Exposed .env", severity="high",
                                                target=c.targets[0], module="arsenal/nuclei"))
                return []
            o.register(AgentSpec(name, "stub", runner, network_access=name != "quality",
                                 active=name in ("webvuln", "nuclei")))
        return o

    monkeypatch.setattr(orch_mod, "builtin_orchestrator", factory)
    return log


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # по умолчанию — не TTY
    return tmp_path


# ── разбор цели ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("raw, url, host", [
    ("https://my-site.example/app?x=1#frag", "https://my-site.example/app?x=1", "my-site.example"),
    ("my-site.example", "https://my-site.example/", "my-site.example"),
    ("localhost:8000", "http://localhost:8000/", "localhost"),
    ("127.0.0.1:5000/api", "http://127.0.0.1:5000/api", "127.0.0.1"),
    ("HTTP://LocalHost:3000", "http://LocalHost:3000/", "localhost"),
])
def test_normalize_target(raw, url, host):
    assert qs.normalize_target(raw) == (url, host)


@pytest.mark.parametrize("raw", [
    "", "ftp://my-site.example", "https://user:pass@my-site.example", "https://*.my-site.example",
    "https://[::1]:8000/", "https://my-site.example:99999/",
])
def test_normalize_target_rejects(raw):
    with pytest.raises(ValueError):
        qs.normalize_target(raw)


def test_self_scope_fields():
    data = qs.self_scope("my-site.example", "https://my-site.example/", researcher="me")
    assert data["in_scope"] == ["my-site.example"]
    assert data["authorized"] is True
    assert data["platform"] == "self"
    assert data["rate_limit_rps"] == 3
    assert data["researcher"] == "me"
    assert data["out_of_scope"] == []
    assert data["rules"] == qs.SELF_RULES
    assert "без DoS" in data["rules"] and "эксфильтрации" in data["rules"]


def test_warning_text_says_not_for_third_parties():
    text = qs.WARNING.format(url="https://x.example/", host="x.example")
    assert "НЕ инструмент" in text and "третьих лиц" in text
    assert "ответственность" in text and "чужую компанию" in text


# ── полный прогон ─────────────────────────────────────────────────────────
def test_quickscan_creates_scope_and_runs_deep(workdir, fake_agents, capsys):
    rc = cli.main(["quickscan", "https://my-site.example/", "--yes-i-own-this"])
    out = capsys.readouterr().out

    assert rc == 0
    data = json.loads((workdir / "quickscan-my-site.example.json").read_text())
    assert data["in_scope"] == ["my-site.example"]          # без *.wildcard
    assert data["authorized"] is True and data["platform"] == "self"
    assert data["rate_limit_rps"] == 3
    assert data["rules"] == qs.SELF_RULES

    assert fake_agents["calls"] == DEEP                    # именно профиль deep, по порядку
    ctx = fake_agents["contexts"][0]
    assert ctx.targets == ["https://my-site.example/"]
    assert ctx.authorized is True and ctx.allow_active is True
    assert ctx.scope.in_scope == ["my-site.example"]

    run_dir = workdir / ".apex" / "quickscan-my-site.example"
    assert (run_dir / "report.md").is_file() and (run_dir / "report.html").is_file()
    assert "ТОЛЬКО ДЛЯ ВАШЕЙ СОБСТВЕННОЙ ИНФРАСТРУКТУРЫ" in out   # предупреждение не тихое
    assert "сводка по серьёзности" in out and "high: 1" in out
    assert "Exposed .env" in out
    assert "report.md" in out


def test_refuses_without_confirmation_non_interactive(workdir, fake_agents, capsys):
    rc = cli.main(["quickscan", "https://my-site.example/"])
    err = capsys.readouterr().err

    assert rc == 3
    assert "--yes-i-own-this" in err
    assert not (workdir / "quickscan-my-site.example.json").exists()
    assert fake_agents["calls"] == []
    assert not (workdir / ".apex").exists()


def test_interactive_wrong_answer_refuses(workdir, fake_agents, monkeypatch):
    monkeypatch.setattr(qs, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(qs, "_read_line", lambda prompt: "yes")
    assert cli.main(["quickscan", "my-site.example"]) == 3
    assert not (workdir / "quickscan-my-site.example.json").exists()
    assert fake_agents["calls"] == []


def test_interactive_eof_refuses(workdir, fake_agents, monkeypatch):
    def eof(prompt):
        raise EOFError

    monkeypatch.setattr(qs, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(qs, "_read_line", eof)
    assert cli.main(["quickscan", "my-site.example"]) == 3
    assert fake_agents["calls"] == []


def test_interactive_typing_host_confirms(workdir, fake_agents, monkeypatch):
    prompts: list[str] = []
    monkeypatch.setattr(qs, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(qs, "_read_line", lambda prompt: prompts.append(prompt) or " My-Site.Example ")
    assert cli.main(["quickscan", "my-site.example"]) == 0
    assert "my-site.example" in prompts[0]
    assert fake_agents["calls"] == DEEP


def test_existing_scope_not_overwritten_without_force(workdir, fake_agents, capsys):
    path = workdir / "quickscan-my-site.example.json"
    path.write_text('{"keep": true}')
    rc = cli.main(["quickscan", "https://my-site.example/", "--yes-i-own-this"])

    assert rc == 2
    assert path.read_text() == '{"keep": true}'
    assert "--force" in capsys.readouterr().err
    assert fake_agents["calls"] == []


def test_existing_scope_overwritten_with_force(workdir, fake_agents):
    path = workdir / "quickscan-my-site.example.json"
    path.write_text('{"keep": true}')
    assert cli.main(["quickscan", "https://my-site.example/", "--yes-i-own-this", "--force"]) == 0
    assert json.loads(path.read_text())["in_scope"] == ["my-site.example"]
    assert fake_agents["calls"] == DEEP


def test_force_does_not_write_through_symlink(workdir, fake_agents):
    victim = workdir / "victim.json"
    victim.write_text("original")
    (workdir / "quickscan-my-site.example.json").symlink_to(victim)
    assert cli.main(["quickscan", "https://my-site.example/", "--yes-i-own-this", "--force"]) == 2
    assert victim.read_text() == "original"
    assert fake_agents["calls"] == []


def test_custom_scope_file_and_rps(workdir, fake_agents):
    assert cli.main(["quickscan", "localhost:8000", "--yes-i-own-this",
                     "--scope-file", "mine.json", "--rps", "1.5"]) == 0
    data = json.loads((workdir / "mine.json").read_text())
    assert data["in_scope"] == ["localhost"] and data["rate_limit_rps"] == 1.5
    assert fake_agents["contexts"][0].targets == ["http://localhost:8000/"]


@pytest.mark.parametrize("rps", ["0", "-1", "100"])
def test_rps_out_of_range_rejected(workdir, fake_agents, rps):
    assert cli.main(["quickscan", "my-site.example", "--yes-i-own-this", "--rps", rps]) == 2
    assert not (workdir / "quickscan-my-site.example.json").exists()


def test_invalid_url_rejected_before_anything(workdir, fake_agents):
    assert cli.main(["quickscan", "https://u:p@my-site.example/", "--yes-i-own-this"]) == 2
    assert list(Path(workdir).iterdir()) == []
    assert fake_agents["calls"] == []


def test_manual_bug_bounty_path_unchanged(workdir, fake_agents):
    """`--scope file.json orchestrate` по-прежнему по умолчанию baseline и без активных агентов."""
    Path("program.json").write_text(json.dumps(
        {"program": "BB", "authorized": True, "in_scope": ["*.target.example"]}))
    assert cli.main(["--scope", "program.json", "--i-am-authorized", "orchestrate"]) == 0
    assert fake_agents["calls"] == ["web", "secrets", "quality"]
    assert fake_agents["contexts"][0].allow_active is False
