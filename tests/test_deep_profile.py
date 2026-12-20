"""Профиль orchestrate `deep`, гейт активных агентов и консервативный nuclei. Без сети."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from apex import cli
from apex.http import SafeHTTP
from apex.modules import arsenal, webvuln
from apex.orchestrator import (
    PROFILES,
    AgentContext,
    AgentSpec,
    AgentUnavailable,
    Orchestrator,
    builtin_orchestrator,
)
from apex.scope import Scope
from apex.store import Store


def _context(tmp_path: Path, **kw) -> AgentContext:
    base = {
        "scope": Scope(program="Self", authorized=True, in_scope=["app.example"], rate_limit_rps=3),
        "store": Store(tmp_path / "state.json"),
        "http": SafeHTTP(),
        "authorized": True,
        "targets": ["https://app.example/"],
        "allow_active": True,
    }
    base.update(kw)
    return AgentContext(**base)


def _active_orchestrator(calls: list[str]) -> Orchestrator:
    o = Orchestrator()
    o.register(AgentSpec("probe", "active", lambda c: calls.append("probe") or [],
                         network_access=True, active=True))
    return o


# ── профиль ───────────────────────────────────────────────────────────────
def test_deep_profile_order():
    assert PROFILES["deep"] == ("recon", "web", "webvuln", "nuclei", "quality")
    assert builtin_orchestrator().plan(PROFILES["deep"]) == list(PROFILES["deep"])


def test_sqlmap_is_not_in_any_profile_or_agent():
    for agents in PROFILES.values():
        assert not any("sqlmap" in a for a in agents)
    assert not any("sqlmap" in name for name in builtin_orchestrator().agents)


def test_active_agents_are_marked_active():
    agents = builtin_orchestrator().agents
    assert agents["webvuln"].active and agents["nuclei"].active
    assert not any(agents[n].active for n in ("recon", "web", "secrets", "quality"))


def test_existing_profiles_unchanged():
    assert PROFILES["baseline"] == ("web", "secrets", "quality")
    assert PROFILES["passive"] == ("recon", "secrets", "quality")


# ── гейт активных агентов ─────────────────────────────────────────────────
def test_active_agent_refused_without_allow_active(tmp_path):
    calls: list[str] = []
    with pytest.raises(PermissionError, match="--allow-active"):
        _active_orchestrator(calls).run(_context(tmp_path, allow_active=False), ["probe"])
    assert calls == []


def test_active_agent_requires_explicit_targets(tmp_path):
    calls: list[str] = []
    with pytest.raises(ValueError, match="--target"):
        _active_orchestrator(calls).run(_context(tmp_path, targets=None), ["probe"])
    assert calls == []


def test_active_agent_refuses_out_of_scope_target(tmp_path):
    calls: list[str] = []
    ctx = _context(tmp_path, targets=["https://app.example/", "https://other.example/"])
    with pytest.raises(PermissionError, match="ВНЕ scope"):
        _active_orchestrator(calls).run(ctx, ["probe"])
    assert calls == []


def test_active_agent_still_requires_authorization(tmp_path):
    calls: list[str] = []
    with pytest.raises(PermissionError):
        _active_orchestrator(calls).run(_context(tmp_path, authorized=False), ["probe"])
    assert calls == []


def test_active_gate_runs_before_any_agent(tmp_path):
    """Гейт срабатывает до первого (даже пассивного) агента плана."""
    calls: list[str] = []
    o = _active_orchestrator(calls)
    o.register(AgentSpec("passive", "p", lambda c: calls.append("passive") or [], network_access=True))
    with pytest.raises(PermissionError):
        o.run(_context(tmp_path, allow_active=False), ["passive", "probe"])
    assert calls == []


def test_dry_run_of_deep_needs_no_gate(tmp_path):
    summary = builtin_orchestrator().run(
        _context(tmp_path, allow_active=False, targets=None), PROFILES["deep"], dry_run=True
    )
    assert [r.status for r in summary.results] == ["planned"] * 5


def test_unavailable_agent_is_reported_and_run_continues(tmp_path):
    calls: list[str] = []
    o = Orchestrator()

    def missing(_c):
        raise AgentUnavailable("tool not installed")

    o.register(AgentSpec("tool", "t", missing))
    o.register(AgentSpec("after", "a", lambda c: calls.append("after") or []))
    summary = o.run(_context(tmp_path), ["tool", "after"])
    assert [r.status for r in summary.results] == ["unavailable", "completed"]
    assert summary.results[0].error == "tool not installed"
    assert calls == ["after"]
    assert summary.ok


def test_builtin_nuclei_agent_unavailable_without_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(arsenal, "have", lambda tool: False)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("subprocess must not run"))
    summary = builtin_orchestrator().run(_context(tmp_path), ["nuclei"])
    assert summary.results[0].status == "unavailable"
    assert "nuclei" in summary.results[0].error


def test_builtin_webvuln_agent_unavailable_without_scanner(tmp_path, monkeypatch):
    monkeypatch.setattr(webvuln, "_candidate_roots", lambda: [Path("/nonexistent/xyz")])
    summary = builtin_orchestrator().run(_context(tmp_path), ["webvuln"])
    assert summary.results[0].status == "unavailable"


def test_cli_deep_without_allow_active_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("p.json").write_text(json.dumps({"program": "Self", "authorized": True, "in_scope": ["app.example"]}))
    rc = cli.main(["--scope", "p.json", "--i-am-authorized", "orchestrate", "--profile", "deep",
                   "--target", "https://app.example/"])
    assert rc == 3
    assert "--allow-active" in capsys.readouterr().err


# ── nuclei: консервативные флаги ─────────────────────────────────────────
@pytest.mark.parametrize("rps, expected", [
    (3, ["-rl", "3", "-rld", "1s"]),
    (2.7, ["-rl", "2", "-rld", "1s"]),
    (0.5, ["-rl", "1", "-rld", "2s"]),
    (0.3, ["-rl", "1", "-rld", "4s"]),
    (0, ["-rl", "1", "-rld", "10s"]),
])
def test_nuclei_rate_never_exceeds_scope(rps, expected):
    assert arsenal.nuclei_rate_flags(rps) == expected


def test_nuclei_command_is_conservative():
    cmd = arsenal.nuclei_command("https://app.example/", 3)
    assert cmd[:3] == ["nuclei", "-u", "https://app.example/"]
    assert "-ni" in cmd
    tags = cmd[cmd.index("-etags") + 1].split(",")
    for tag in ("dos", "fuzz", "intrusive", "bruteforce", "default-login"):
        assert tag in tags
    for flag in ("-dast", "-code", "-headless", "-esc", "-fr", "-follow-redirects"):
        assert flag not in cmd
    assert cmd[cmd.index("-c") + 1] == "5"


def test_run_nuclei_uses_safe_command_and_parses_jsonl(tmp_path, monkeypatch):
    seen: list[list[str]] = []
    line = json.dumps({"template-id": "exposed-env", "matched-at": "https://app.example/.env",
                       "info": {"name": "Exposed .env", "severity": "high"}})

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(stdout=line + "\nnot json\n", returncode=0)

    monkeypatch.setattr(arsenal, "have", lambda tool: True)
    monkeypatch.setattr(arsenal.subprocess, "run", fake_run)
    ctx = _context(tmp_path)
    out = arsenal.run_nuclei(ctx.scope, ctx.store, True, ["https://app.example/"])
    assert seen == [arsenal.nuclei_command("https://app.example/", 3)]
    assert [f.severity for f in out] == ["high"]
    assert out[0].module == "arsenal/nuclei"


@pytest.mark.parametrize("sev", ["critical", "high", "medium", "low", "info"])
def test_nuclei_severity_is_not_inflated_by_cvss(tmp_path, monkeypatch, sev):
    line = json.dumps({"template-id": "t", "info": {"name": "n", "severity": sev}})
    monkeypatch.setattr(arsenal, "have", lambda tool: True)
    monkeypatch.setattr(arsenal.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=line))
    ctx = _context(tmp_path)
    out = arsenal.run_nuclei(ctx.scope, ctx.store, True, ["https://app.example/"])
    assert out[0].severity == sev


def _timeout_run(line: str):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"), output=line + "\n")
    return fake_run


def test_nuclei_timeout_keeps_partial_findings(tmp_path, monkeypatch):
    line = json.dumps({"template-id": "t", "info": {"name": "Partial", "severity": "medium"}})
    monkeypatch.setattr(arsenal, "have", lambda tool: True)
    monkeypatch.setattr(arsenal.subprocess, "run", _timeout_run(line))
    ctx = _context(tmp_path)
    with pytest.raises(arsenal.NucleiTimeout, match="частичных находок: 1"):
        arsenal.run_nuclei(ctx.scope, ctx.store, True, ["https://app.example/"], timeout=5)
    assert [f.title for f in ctx.store.findings] == ["[nuclei] Partial"]


def test_nuclei_timeout_bytes_output_is_decoded(tmp_path, monkeypatch):
    line = json.dumps({"template-id": "t", "info": {"name": "B", "severity": "low"}}).encode()
    monkeypatch.setattr(arsenal, "have", lambda tool: True)

    def bytes_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1, output=line)

    monkeypatch.setattr(arsenal.subprocess, "run", bytes_run)
    ctx = _context(tmp_path)
    with pytest.raises(arsenal.NucleiTimeout):
        arsenal.run_nuclei(ctx.scope, ctx.store, True, ["https://app.example/"])
    assert len(ctx.store.findings) == 1


def test_deep_nuclei_agent_timeout_is_failed_but_findings_saved(tmp_path, monkeypatch):
    line = json.dumps({"template-id": "t", "info": {"name": "Partial", "severity": "high"}})
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        raise subprocess.TimeoutExpired(cmd, kwargs["timeout"], output=line)

    monkeypatch.setattr(arsenal, "have", lambda tool: True)
    monkeypatch.setattr(arsenal.subprocess, "run", fake_run)
    ctx = _context(tmp_path)
    summary = builtin_orchestrator().run(ctx, ["nuclei"])
    assert summary.results[0].status == "failed"
    assert "неполный" in summary.results[0].error
    assert "-as" in seen[0]                          # deep: шаблоны по технологиям
    assert len(Store(tmp_path / "state.json").findings) == 1   # сохранено на диск


def test_manual_nuclei_keeps_full_template_set():
    assert "-as" not in arsenal.nuclei_command("https://app.example/", 3)
    assert "-as" in arsenal.nuclei_command("https://app.example/", 3, automatic_scan=True)


def test_run_nuclei_refuses_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(arsenal, "have", lambda tool: True)
    monkeypatch.setattr(arsenal.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    ctx = _context(tmp_path)
    with pytest.raises(PermissionError):
        arsenal.run_nuclei(ctx.scope, ctx.store, True, ["https://other.example/"])


# ── webvuln: запросы сканера через scope-гейт и rate-limit ────────────────
class _Prep:
    def __init__(self, url):
        self.url = url


class _FakeSession:
    def __init__(self):
        self.sent: list[str] = []

    def send(self, request, **kwargs):
        self.sent.append(request.url)
        return SimpleNamespace(status_code=200)


def test_webvuln_session_is_scope_guarded_and_throttled(tmp_path, monkeypatch):
    attempts: list[tuple[str, str]] = []

    class FakeScanner:
        last = None

        def __init__(self, url):
            self.session = _FakeSession()
            self.findings = [{"vulnerability": "Reflected XSS", "severity": "HIGH", "detail": "param=q"}]
            FakeScanner.last = self

        def run(self, crawl=True):
            # исходный запрос, in-scope хоп и редирект на чужой хост
            for url in ("https://app.example/?q=1", "https://app.example/next",
                        "https://evil.example/steal"):
                try:
                    self.session.send(_Prep(url))
                    attempts.append((url, "sent"))
                except Exception as exc:  # сканер глотает ошибки запросов
                    attempts.append((url, type(exc).__name__))

    throttled: list[int] = []
    monkeypatch.setattr(webvuln, "_import_scanner", lambda: (FakeScanner, None))
    ctx = _context(tmp_path)
    http = SimpleNamespace(_throttle=lambda: throttled.append(1))
    out = webvuln.run(ctx.scope, ctx.store, http, True, ["https://app.example/"])

    assert FakeScanner.last.session.sent == ["https://app.example/?q=1", "https://app.example/next"]
    assert attempts[-1] == ("https://evil.example/steal", "PermissionError")
    assert len(throttled) == 2  # лимит на каждый реально ушедший запрос
    assert [f.module for f in out] == ["webvuln"]


def test_webvuln_local_throttle_respects_rps(monkeypatch):
    sleeps: list[float] = []
    clock = iter([100.0, 100.0, 100.0, 100.0])
    monkeypatch.setattr(webvuln.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(webvuln.time, "sleep", lambda s: sleeps.append(s))
    throttle = webvuln._make_throttle(object(), 2)
    throttle()
    throttle()
    assert sleeps and abs(sleeps[-1] - 0.5) < 1e-9
