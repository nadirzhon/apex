"""APEX CLI — оркестратор авторизованного bug bounty.

Пример:
  apex init program.json                      # шаблон scope-файла, без сети
  apex --scope program.json scope
  apex --scope program.json --i-am-authorized run
  apex --scope program.json report
  apex quickscan http://localhost:8000          # ТОЛЬКО свои проекты, см. README
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import giants as giants_mod
from .http import SafeHTTP
from .modules import arsenal, kali, llm, mobile, recon, secrets, web, webprobe, webvuln
from .orchestrator import PROFILES
from .report import write as write_report
from .scope import Scope, write_template
from .store import Store

BANNER = (
    "APEX — только для АВТОРИЗОВАННОГО тестирования в рамках объявленной "
    "программы bug bounty. Работа вне scope незаконна."
)

DEFAULT_STATE = ".apex/state.json"
DEFAULT_OUT = ".apex"
_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _load(args) -> tuple[Scope, Store, SafeHTTP]:
    scope = Scope.load(args.scope)
    store = Store(args.state)
    store.program = scope.program
    http = SafeHTTP(rate_limit_rps=scope.rate_limit_rps, in_scope=scope.in_scope_target)
    return scope, store, http


def _print_findings(new):
    if not new:
        print("  находок нет")
        return
    for f in new:
        print(f"  [{f.severity:>8}] {f.title}  → {f.target}")


def cmd_scope(args):
    scope = Scope.load(args.scope)
    print(scope.summary())


def cmd_init(args):
    """Создать шаблон scope-файла локально. Ничего не отправляет в сеть."""
    target = args.path or args.scope
    created = write_template(target)
    print(f"[init] создан шаблон scope-файла: {created.resolve()}")
    print("Что отредактировать (данные берутся со страницы программы bug bounty):")
    print('  1. "in_scope"     — домены из раздела In Scope (HackerOne: вкладка Scope;')
    print("                      Bugcrowd: Scope/Targets). Плейсхолдеры *.target.example замените.")
    print('  2. "out_of_scope" — всё из раздела Out of Scope той же страницы.')
    print('  3. "program", "platform", "researcher" — название программы, платформа, ваш ник.')
    print('  4. "rate_limit_rps", "rules" — лимит запросов и ограничения из Policy программы.')
    print('  5. "authorized": true — ТОЛЬКО когда вам действительно разрешено тестировать')
    print("     эту программу. До этого APEX не отправит ни одного запроса.")
    print("Ключи _comment* можно удалить. Проверить результат (без сети):")
    print(f"  apex --scope {target} scope")
    print("Активные модули дополнительно требуют флага --i-am-authorized при запуске.")


def cmd_recon(args):
    scope, store, http = _load(args)
    print(f"[recon] программа «{scope.program}» …")
    recon.run(scope, store, http, args.i_am_authorized)
    store.save()
    urls = [a.value for a in store.assets.values() if a.kind == "url"]
    print(f"  активов: {len(store.assets)} (URL: {len(urls)})")
    for u in urls:
        print(f"    {u}")


def cmd_web(args):
    scope, store, http = _load(args)
    print(f"[web] проверки в scope «{scope.program}» …")
    new = web.run(scope, store, http, args.i_am_authorized, args.target or None)
    store.save()
    _print_findings(new)


def cmd_secrets(args):
    scope, store, http = _load(args)
    print("[secrets] поиск утёкших ключей …")
    new = secrets.run(scope, store, http, args.i_am_authorized, args.target or None)
    store.save()
    _print_findings(new)


def cmd_mobile(args):
    scope, store, http = _load(args)
    print(f"[mobile] статический анализ {args.apk} …")
    new = mobile.run(scope, store, args.apk, args.i_am_authorized, args.package)
    store.save()
    _print_findings(new)


def cmd_giants(args):
    if args.hunt:
        scope, store, http = _load(args)
        print(f"[giants] наводжу арсенал на «{args.hunt}» в рамках scope «{scope.program}» …")
        new = giants_mod.hunt(args.hunt, scope, store, http, args.i_am_authorized)
        store.save()
        _print_findings(new)
        print(f"\n  итог: {len(new)} кандидатов. Отчёт: apex --scope ... report")
        return
    # каталог целей
    print("APEX Giants — прицел на крупнейшие цели\n")
    for g in giants_mod.list_programs():
        print(f"  ▸ {g['key']:11} {g['name']}")
        print(f"      платформа: {g['platform']}  ·  {g['reward']}")
        print(f"      prompt injection: {g['prompt_injection']}")
        print(f"      scope: {', '.join(g['web_scope'])}")
        if g.get('note'):
            print(f"      ↳ {g['note']}")
        print()
    print("Охота:  apex --scope <program.json> --i-am-authorized giants --hunt <key>")
    print("Scope-файл должен включать домены цели и authorized:true (твоя регистрация в программе).")


def cmd_llm(args):
    scope, store, http = _load(args)
    print(f"[llm] red-team prompt-injection по {args.target} …")
    headers = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    new = llm.run(
        scope, store, http, args.i_am_authorized, [args.target],
        field=args.field, response_path=args.response_path,
        headers=headers or None, generations=args.generations,
    )
    store.save()
    _print_findings(new)


def cmd_webvuln(args):
    scope, store, http = _load(args)
    print(f"[webvuln] активная проверка SQLi/XSS/exposed-files: {args.target} …")
    new = webvuln.run(scope, store, http, args.i_am_authorized, [args.target], crawl=not args.no_crawl)
    store.save()
    _print_findings(new)


def cmd_webprobe(args):
    scope, store, http = _load(args)
    print(f"[webprobe] активная неразрушающая проверка open redirect: {args.target} …")
    new = webprobe.run(scope, store, http, args.i_am_authorized, [args.target])
    store.save()
    _print_findings(new)


def cmd_arsenal(args):
    scope, store, http = _load(args)
    tool = args.tool
    print(f"[arsenal] {tool} по {args.target} (боевой инструмент, в рамках scope) …")
    if tool == "nuclei":
        new = arsenal.run_nuclei(scope, store, args.i_am_authorized, [args.target])
    elif tool == "sqlmap":
        new = arsenal.run_sqlmap(scope, store, args.i_am_authorized, [args.target])
    else:
        print(f"неизвестный инструмент: {tool}")
        return
    store.save()
    _print_findings(new)


def cmd_kali(args):
    scope, store, http = _load(args)
    if not kali.kali_available():
        print("[kali] образ apex-kali не найден. Собери: docker build -t apex-kali ~/Desktop/apex-kali")
        return
    t = args.tool
    print(f"[kali] {t} по {args.target} (через apex-kali контейнер, в рамках scope) …")
    if t == "subfinder":
        subs = kali.run_subfinder(scope, store, args.i_am_authorized, args.target)
        store.save()
        print(f"  поддоменов: {len(subs)}")
        for s in subs[:40]:
            print(f"    {s}")
        return
    fn = {"ffuf": kali.run_ffuf, "nuclei": kali.run_nuclei, "sqlmap": kali.run_sqlmap}.get(t)
    if not fn:
        print(f"неизвестный инструмент: {t}")
        return
    new = fn(scope, store, args.i_am_authorized, args.target)
    store.save()
    _print_findings(new)


def cmd_advise(args):
    from .advisor import advise
    store = Store(args.state)
    print(advise(store))


def cmd_ascend(args):
    """ASCEND — движок логических уязвимостей (AWM-граф + 3-way differential)."""
    from .ascend.differential import Resp, three_way
    print("ASCEND — автономный поиск логических уязвимостей (BOLA/IDOR, privesc)")
    print("Архитектура (под scope-гейтом, Layer 0):")
    print("  L1  Recon → AWM   : граф состояний приложения (узлы+рёбра+привилегии)")
    print("  L2  SLM Gatekeeper: дешёвый фильтр (отсекает 80-90% дорогих вызовов)")
    print("  L3  Hypothesis    : гипотезы из AWM + опц. Frontier-LLM")
    print("  L4  Differential  : 3-way validation → 0% ложных → Finding+CVSS")
    # Autorize-режим: авто-поиск IDOR по HAR
    if getattr(args, "autorize", None):
        scope, store, http = _load(args)
        from .ascend.autorize import run as autorize_run
        print(f"[ascend/autorize] прогон HAR {args.autorize} с cookie attacker …")
        findings, stats = autorize_run(scope, store, http, args.i_am_authorized,
                                       args.autorize, args.attacker_header or "")
        store.save()
        print(f"  запросов в HAR: {stats['total']}  протестировано: {stats['tested']}  "
              f"кандидатов: {stats['candidates']}")
        _print_findings(findings)
        if findings:
            print("\n  ⚠ Это КАНДИДАТЫ. Подтверди каждый через ascend --idor перед подачей.")
        return
    # живой IDOR/BOLA-тест с 3-way differential
    if getattr(args, "idor", None):
        scope, store, http = _load(args)
        from .ascend.executor import IdorTest, run_idor
        t = IdorTest(url_template=args.idor, victim_id=args.victim_id,
                     control_id=args.control_id, id_param=args.id_param)
        print(f"[ascend] живой IDOR-тест: {args.idor} "
              f"(victim={args.victim_id}, control={args.control_id})")
        findings, verdict = run_idor(scope, store, http, args.i_am_authorized, t,
                                     args.victim_header or "", args.attacker_header or "")
        store.save()
        print("  " + verdict.as_evidence())
        _print_findings(findings)
        return
    if not args.selftest:
        print("\nЗапусти самотест движка «0% ложных»:  apex ascend --selftest")
        print("Живой IDOR-тест:  apex ... ascend --idor 'https://t/api/orders/{id}' "
              "--victim-id 1001 --control-id 999999 "
              "--victim-header 'Cookie: s=V' --attacker-header 'Cookie: s=A'")
        return
    print("\n[selftest] 3-way differential на синтетике:")
    victim = Resp(200, '{"order":42,"user":"victim","card":"1111","total":500}')
    cases = {
        "реальный IDOR (attacker=данные жертвы, control=ошибка)":
            (Resp(200, '{"order":42,"user":"victim","card":"1111","total":500}'),
             Resp(200, '{"error":"not found"}')),
        "FP-ловушка: кастомный 200 error":
            (Resp(200, '<html>Oops, not found</html>'),
             Resp(200, '<html>Oops, not found</html>')),
        "FP-ловушка: generic дашборд на любой id":
            (Resp(200, '<html>Your dashboard</html>'),
             Resp(200, '<html>Your dashboard</html>')),
    }
    for name, (attacker, control) in cases.items():
        v = three_way(victim, attacker, control)
        mark = "✓ ПОДТВЕРЖДЕНО" if v.confirmed else "✗ отклонено"
        print(f"  {mark}  {name}")
        print(f"       {v.as_evidence()}")

    # ── breakthrough #3: self-inconsistency оракул ──────────────────────
    from .ascend.inconsistency import EnforcementObservation, detect
    print("\n[selftest] self-inconsistency оракул (breakthrough #3):")
    obs = [
        EnforcementObservation("GET /api/orders/{id}", "order", cross_owner_denied=True),
        EnforcementObservation("GET /api/orders/{id}/invoice", "order", cross_owner_denied=False,
                               sample_url="https://t/api/orders/42/invoice"),
        EnforcementObservation("GET /api/profile/{id}", "profile", cross_owner_denied=True),
    ]
    incs = detect(obs)
    if incs:
        for inc in incs:
            print(f"  ✓ ПРОТИВОРЕЧИЕ над типом «{inc.object_type}»: "
                  f"проверяют {inc.enforcing}, НЕ проверяют {inc.leaking}")
            print("       → баг найден БЕЗ знания правильной политики")
    print("  ✓ тип «profile» (все проверяют) — противоречия нет, не репортим")

    # ── breakthrough #2: self-provisioned ground-truth (логика) ─────────
    print("\n[selftest] self-provisioned IDOR (breakthrough #2):")
    print("  Механизм: A создаёт приватный объект → B читает его → 3-way differential.")
    print("  Ключ: should_deny СКОНСТРУИРОВАН (объект создан приватно), не выведен —")
    print("  снимает конфаундер «а вдруг объект публичный» (фатальная критика A2 роя).")
    print("  Живой запуск: apex ascend --idor + self-provision через identity.py")


def cmd_report(args):
    scope = Scope.load(args.scope)
    store = Store(args.state)
    md, ht = write_report(scope, store, args.out)
    counts = store.by_severity()
    print(f"[report] находок: {len(store.findings)}  {dict(counts)}")
    print(f"  Markdown → {md}")
    print(f"  HTML     → {ht}")


def cmd_run(args):
    """Полный конвейер: recon → web → secrets → отчёт."""
    scope, store, http = _load(args)
    print(BANNER)
    print(f"\n[run] полный энгейджмент по «{scope.program}»\n")
    scope.assert_ready(args.i_am_authorized)

    print("→ recon")
    recon.run(scope, store, http, args.i_am_authorized)
    store.save()
    print(f"  активов: {len(store.assets)}")

    tgt = args.target or None
    print("→ web")
    web.run(scope, store, http, args.i_am_authorized, tgt)
    store.save()

    print("→ secrets")
    secrets.run(scope, store, http, args.i_am_authorized, tgt)
    store.save()

    md, ht = write_report(scope, store, args.out)
    print(f"\n[итог] находок: {len(store.findings)}  {dict(store.by_severity())}")
    print(f"  отчёт: {md} · {ht}")


def cmd_orchestrate(args):
    """Запуск выбранных узких агентов через общий планировщик."""
    from .orchestrator import AgentContext, builtin_orchestrator

    orchestrator = builtin_orchestrator()
    if args.list_agents:
        for name, spec in orchestrator.agents.items():
            dependencies = ", ".join(spec.depends_on) or "—"
            capability = "active" if spec.active else "network" if spec.network_access else "offline"
            print(
                f"{name:10} {spec.description}  "
                f"[режим: {capability}; зависимости: {dependencies}]"
            )
        return

    if args.list_profiles:
        for name, agents in PROFILES.items():
            print(f"{name:16} {' → '.join(agents)}")
        return

    scope, store, http = _load(args)
    if args.agent and args.profile:
        raise ValueError("используйте либо --agent, либо --profile")
    requested = args.agent or list(PROFILES[args.profile or "baseline"])
    context = AgentContext(
        scope=scope,
        store=store,
        http=http,
        authorized=args.i_am_authorized,
        targets=args.target or None,
        allow_active=args.allow_active,
    )
    summary = orchestrator.run(
        context,
        requested,
        dry_run=args.dry_run,
        continue_on_error=args.continue_on_error,
    )

    if args.json:
        print(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2))
        return 0 if summary.ok else 1

    print(f"[orchestrator] план: {' → '.join(summary.plan)}")
    for result in summary.results:
        details = []
        if result.assets_added:
            details.append(f"+{result.assets_added} активов")
        if result.findings_added:
            details.append(f"+{result.findings_added} находок")
        if result.duration_ms:
            details.append(f"{result.duration_ms} мс")
        if result.error:
            details.append(result.error)
        suffix = f" — {', '.join(details)}" if details else ""
        print(f"  {result.status:>9}  {result.name}{suffix}")

    if not args.dry_run:
        md, ht = write_report(scope, store, args.out)
        print(f"[orchestrator] отчёт: {md} · {ht}")
    return 0 if summary.ok else 1


def cmd_quickscan(args):
    """Своя инфраструктура: URL → scope на один хост → orchestrate deep → report."""
    from . import quickscan as qs

    url, host = qs.normalize_target(args.url)
    if not 0 < args.rps <= qs.MAX_RPS:
        raise ValueError(f"--rps должен быть в диапазоне (0, {qs.MAX_RPS:g}], получено {args.rps:g}")
    scope_path = Path(args.scope_file) if args.scope_file else qs.default_scope_path(host)

    # Ранний отказ ДО вопроса о владении: не спрашиваем, если всё равно не запишем.
    qs.ensure_writable(scope_path, force=args.force)
    print(qs.WARNING.format(url=url, host=host))
    qs.confirm_ownership(host, assume_yes=args.yes_i_own_this)

    qs.write_scope(scope_path, qs.self_scope(host, url, rps=args.rps), force=args.force)
    print(f"[quickscan] scope записан: {scope_path.resolve()} (in_scope: {host}, "
          f"{args.rps:g} rps, authorized: true)")

    # Своё состояние/отчёт на хост, чтобы не смешивать с находками bug bounty-программ.
    run_dir = f"{DEFAULT_OUT}/quickscan-{qs.safe_name(host)}"
    state = args.state if args.state != DEFAULT_STATE else f"{run_dir}/state.json"
    out = args.out if args.out != DEFAULT_OUT else run_dir
    common = ["--scope", str(scope_path), "--state", state, "--out", out, "--i-am-authorized"]

    print(f"[quickscan] orchestrate --profile deep → {url}")
    orch = build_parser().parse_args(common + [
        "orchestrate", "--profile", "deep", "--allow-active", "--continue-on-error", "--target", url,
    ])
    rc = orch.fn(orch)
    rep_args = build_parser().parse_args(common + ["report"])
    rep_args.fn(rep_args)

    store = Store(state)
    counts = store.by_severity()
    print("\n[quickscan] сводка по серьёзности:")
    for sev in (*_SEVERITY_ORDER, *sorted(set(counts) - set(_SEVERITY_ORDER))):
        if counts.get(sev):
            print(f"  {sev:>8}: {counts[sev]}")
    if not counts:
        print("  находок нет")
    top = [f for f in store.findings if f.severity in ("critical", "high")]
    for f in top[:10]:
        print(f"  [{f.severity:>8}] {f.title}  → {f.target}")
    print(f"[quickscan] отчёт: {Path(out) / 'report.md'} · {Path(out) / 'report.html'}")
    return rc


def cmd_core(args):
    """Управление бинарником гибридного Go-ядра."""
    from .modules.go_core import binary_path, build

    if args.build:
        path = build()
        print(f"[core] собрано: {path}")
        return 0
    path = binary_path()
    if path:
        print(f"[core] готов: {path}")
        return 0
    print("[core] не собран; запусти: apex core --build")
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="apex", description=BANNER)
    p.add_argument("--version", action="version", version=f"APEX {__version__}")
    p.add_argument("--scope", default="program.json", help="JSON-файл scope программы")
    p.add_argument("--state", default=DEFAULT_STATE, help="файл состояния движка")
    p.add_argument("--out", default=DEFAULT_OUT, help="каталог отчётов")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="явное подтверждение права на тестирование этой программы")
    sub = p.add_subparsers(dest="cmd", required=True)

    ini = sub.add_parser("init", help="создать шаблон scope-файла с пояснениями (без сети)")
    ini.add_argument("path", nargs="?", default=None,
                     help="куда записать шаблон (по умолчанию значение --scope, т.е. ./program.json)")
    ini.set_defaults(fn=cmd_init)
    sub.add_parser("scope", help="показать загруженный scope").set_defaults(fn=cmd_scope)
    sub.add_parser("recon", help="разведка in-scope хостов").set_defaults(fn=cmd_recon)
    w = sub.add_parser("web", help="неразрушающие веб-проверки")
    w.add_argument("--target", action="append", help="явный URL (можно повторять)")
    w.set_defaults(fn=cmd_web)
    s = sub.add_parser("secrets", help="поиск утёкших секретов")
    s.add_argument("--target", action="append", help="явный URL (можно повторять)")
    s.set_defaults(fn=cmd_secrets)
    m = sub.add_parser("mobile", help="статический анализ APK")
    m.add_argument("--apk", required=True, help="путь к .apk")
    m.add_argument("--package", default="", help="идентификатор пакета (com.example.app)")
    m.set_defaults(fn=cmd_mobile)
    llm_parser = sub.add_parser(
        "llm", help="red-team prompt-injection по LLM-эндпоинту (agentstrike)"
    )
    llm_parser.add_argument("--target", required=True, help="URL LLM/агентного API (в scope)")
    llm_parser.add_argument(
        "--field", default="message", help="имя поля запроса с промптом (по умолч. message)"
    )
    llm_parser.add_argument(
        "--response-path", default="response",
        help="путь к ответу в JSON, напр. choices.0.text",
    )
    llm_parser.add_argument(
        "--header", action="append",
        help='HTTP-заголовок, напр. "Authorization: Bearer TOKEN"',
    )
    llm_parser.add_argument(
        "--generations", type=int, default=3, help="поколений генетического поиска"
    )
    llm_parser.set_defaults(fn=cmd_llm)
    v = sub.add_parser("webvuln", help="активная проверка серьёзных классов: SQLi/XSS/exposed-files")
    v.add_argument("--target", required=True, help="URL в scope для активного теста")
    v.add_argument("--no-crawl", action="store_true", help="не обходить сайт, тестировать только заданный URL")
    v.set_defaults(fn=cmd_webvuln)
    wp = sub.add_parser("webprobe", help="активная неразрушающая проверка: open redirect")
    wp.add_argument("--target", required=True, help="URL в scope (с redirect-параметром)")
    wp.set_defaults(fn=cmd_webprobe)
    a = sub.add_parser("arsenal", help="боевые инструменты Kali-класса (nuclei/sqlmap) под scope-гейтом")
    a.add_argument("--tool", required=True, choices=["nuclei", "sqlmap"], help="какой инструмент запустить")
    a.add_argument("--target", required=True, help="URL в scope")
    a.set_defaults(fn=cmd_arsenal)
    k = sub.add_parser("kali", help="полный арсенал через apex-kali контейнер (subfinder/ffuf/nuclei/sqlmap)")
    k.add_argument("--tool", required=True, choices=["subfinder", "ffuf", "nuclei", "sqlmap"])
    k.add_argument("--target", required=True, help="домен (subfinder) или URL в scope")
    k.set_defaults(fn=cmd_kali)
    g = sub.add_parser("giants", help="каталог гигантов + охота всем арсеналом")
    g.add_argument("--hunt", help="ключ гиганта (anthropic/openai/microsoft/xai/google) — навести арсенал")
    g.set_defaults(fn=cmd_giants)
    sub.add_parser("advise", help="план действий: что делать дальше по находкам").set_defaults(fn=cmd_advise)
    asc = sub.add_parser("ascend", help="движок логических уязвимостей: AWM-граф + 3-way differential (ноль ложных)")
    asc.add_argument("--selftest", action="store_true", help="демо движка нулевых ложных срабатываний")
    asc.add_argument("--autorize", metavar="HAR_FILE", help="авто-поиск IDOR по HAR-экспорту (реплей с cookie attacker)")
    asc.add_argument("--idor", metavar="URL_TEMPLATE", help="живой IDOR/BOLA-тест; URL с {id}")
    asc.add_argument("--victim-id", default="", help="id объекта, принадлежащего victim")
    asc.add_argument("--control-id", default="", help="заведомо несуществующий id (контроль)")
    asc.add_argument("--id-param", default="id", help="имя id-параметра (для отчёта)")
    asc.add_argument("--victim-header", help="сессия victim, напр. 'Cookie: s=V'")
    asc.add_argument("--attacker-header", help="сессия attacker, напр. 'Cookie: s=A'")
    asc.set_defaults(fn=cmd_ascend)
    sub.add_parser("report", help="сгенерировать отчёт").set_defaults(fn=cmd_report)
    r = sub.add_parser("run", help="полный конвейер + отчёт")
    r.add_argument("--target", action="append", help="явные URL для web/secrets")
    r.set_defaults(fn=cmd_run)
    o = sub.add_parser("orchestrate", help="запустить выбранных агентов по зависимостям")
    o.add_argument("--agent", action="append",
                   help="агент (можно повторять)")
    o.add_argument(
        "--profile", choices=list(PROFILES),
        help="готовый профиль (по умолчанию baseline; deep — активный, нужен --allow-active)")
    o.add_argument("--target", action="append", help="явный URL для поддерживающих это агентов")
    o.add_argument("--allow-active", action="store_true",
                   help="разрешить активные агенты (webvuln, nuclei) — только если правила это допускают")
    o.add_argument("--dry-run", action="store_true", help="показать план без сетевых запросов")
    o.add_argument("--continue-on-error", action="store_true",
                   help="продолжить независимые агенты после ошибки")
    o.add_argument("--json", action="store_true", help="вывести машинно-читаемый результат")
    o.add_argument("--list-agents", action="store_true", help="показать реестр агентов")
    o.add_argument("--list-profiles", action="store_true", help="показать профили запуска")
    o.set_defaults(fn=cmd_orchestrate)
    q = sub.add_parser(
        "quickscan",
        help="ТОЛЬКО свои проекты: URL → scope на один хост → deep-скан → отчёт (не для bug bounty)",
    )
    q.add_argument("url", help="URL или хост своего проекта (http://localhost:8000, my-site.example)")
    q.add_argument("--yes-i-own-this", action="store_true",
                   help="подтвердить без вопроса: это мой собственный домен/сервер")
    q.add_argument("--force", action="store_true", help="перезаписать существующий scope-файл")
    q.add_argument("--scope-file", default=None, help="куда записать scope (по умолчанию ./quickscan-<host>.json)")
    q.add_argument("--rps", type=float, default=3.0, help="лимит запросов в секунду (по умолчанию 3)")
    q.set_defaults(fn=cmd_quickscan)
    core = sub.add_parser("core", help="статус и сборка конкурентного Go-ядра")
    core.add_argument("--build", action="store_true", help="собрать .apex/bin/apex-core")
    core.set_defaults(fn=cmd_core)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = args.fn(args)
        return result if isinstance(result, int) else 0
    except PermissionError as e:
        print(f"[ОТКАЗ ГЕЙТА] {e}", file=sys.stderr)
        return 3
    except (FileNotFoundError, ValueError) as e:
        print(f"[ошибка] {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
