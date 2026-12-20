"""Дирижёр боевых инструментов (Kali-класс): nuclei, sqlmap, ffuf, nmap.

Вместо самописных проверок APEX оркеструет индустриальные инструменты —
их держит в форме мировое сообщество, у них тысячи шаблонов и реальная
эксплуатация. APEX добавляет то, чего у них поодиночке нет: единый
scope-гейт (fail-closed на каждую цель), нормализацию вывода в Finding+CVSS,
приоритизацию по деньгам (advise) и один отчёт под программу.

ВСЕ инструменты здесь активны (шлют пробы/эксплуатируют), поэтому работают
только внутри scope и с --i-am-authorized. Каждый вызов — через scope.guard.
"""
from __future__ import annotations

import json
import math
import shutil
import subprocess

from ..models import Finding
from ..scope import Scope
from ..store import Store

# Вектор подбирается так, чтобы CVSS-оценка попадала в ТОТ ЖЕ уровень, что назвал
# nuclei: Finding пересчитывает severity из вектора. Прежний "high"-вектор
# (C:H/I:H/A:N) давал 9.1 и молча завышал каждую high-находку до critical.
_SEV_CVSS = {
    "critical": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",   # 10.0
    "high": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",       # 7.5
    "medium": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
    "low": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "info": "",
}


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


# ── nuclei: 5000+ шаблонов уязвимостей ───────────────────────────────────
# Консервативный режим по умолчанию — и для `apex arsenal --tool nuclei`, и для
# профиля orchestrate `deep`. Исключаются шаблоны, которые нагружают цель,
# перебирают учётные данные или фаззят ввод; OAST (interactsh) выключен, чтобы
# данные цели не уходили на сторонний callback-сервер. Флаги -dast, -code,
# -headless, -esc, -fr намеренно НЕ передаются (по умолчанию в nuclei они выключены).
NUCLEI_EXCLUDED_TAGS = (
    "dos", "fuzz", "fuzzing", "intrusive", "bruteforce", "brute-force", "default-login",
)
NUCLEI_SAFE_FLAGS = (
    "-jsonl", "-silent", "-nc",
    "-ni",                                    # без interactsh/OAST
    "-etags", ",".join(NUCLEI_EXCLUDED_TAGS),
    "-c", "5",                                # шаблонов параллельно (по умолч. 25)
    "-bs", "1",                               # хостов параллельно на шаблон
    "-timeout", "10",
    "-retries", "1",
    "-mhe", "10",                             # хост «лежит» — прекращаем, а не долбим
)


def nuclei_rate_flags(rps: float) -> list[str]:
    """Лимит nuclei, который никогда не превышает rate_limit_rps scope.

    Раньше было ``int(rps) or 2``: при rps=0.5 nuclei получал 2 запроса/с — в 4 раза
    больше разрешённого. Для rps < 1 растягиваем окно: 1 запрос за ceil(1/rps) секунд.
    """
    rps = max(float(rps), 0.1)               # тот же пол, что у SafeHTTP
    if rps >= 1:
        return ["-rl", str(int(rps)), "-rld", "1s"]
    return ["-rl", "1", "-rld", f"{math.ceil(1 / rps)}s"]


def nuclei_command(url: str, rps: float, *, automatic_scan: bool = False) -> list[str]:
    """``automatic_scan`` (-as): шаблоны подбираются по технологиям, найденным
    wappalyzer-детекцией, — на порядок меньше запросов, чем полный набор."""
    cmd = ["nuclei", "-u", url, *NUCLEI_SAFE_FLAGS, *nuclei_rate_flags(rps)]
    if automatic_scan:
        cmd.append("-as")
    return cmd


class NucleiTimeout(RuntimeError):
    """nuclei не уложился в таймаут. Частичные находки уже сохранены в store."""


def _parse_nuclei_jsonl(stdout: str, url: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(r, dict):
            continue
        info = r.get("info", {})
        sev = str(info.get("severity", "info")).lower()
        findings.append(Finding(
            title=f"[nuclei] {info.get('name', r.get('template-id', 'finding'))}",
            severity=sev,
            target=r.get("matched-at") or r.get("host") or url,
            module="arsenal/nuclei",
            description=f"template: {r.get('template-id', '')}. "
                        + (info.get("description", "") or "")[:300],
            evidence=f"matched-at: {r.get('matched-at', '')}\n"
                     f"type: {r.get('type', '')}\ntemplate: {r.get('template-id', '')}",
            remediation=(info.get("remediation", "") or "")[:400],
            cvss_vector=_SEV_CVSS.get(sev, ""),
            references=(info.get("reference") or [])[:5]
                       if isinstance(info.get("reference"), list) else [],
        ))
    return findings


def run_nuclei(scope: Scope, store: Store, authorized: bool,
               targets: list[str], *, timeout: int = 300,
               automatic_scan: bool = False) -> list[Finding]:
    scope.assert_ready(authorized)
    if not have("nuclei"):
        raise RuntimeError("nuclei не установлен (brew install nuclei).")
    findings: list[Finding] = []
    timed_out: list[str] = []
    for url in targets:
        scope.guard(url)
        try:
            proc = subprocess.run(
                nuclei_command(url, scope.rate_limit_rps, automatic_scan=automatic_scan),
                capture_output=True, text=True, timeout=timeout,
            )
            out = proc.stdout or ""
        except subprocess.TimeoutExpired as exc:
            # Раньше таймаут выбрасывал весь вывод: найденное за 300 с терялось.
            out = exc.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            timed_out.append(url)
        findings.extend(_parse_nuclei_jsonl(out, url))
    for f in findings:
        store.add_finding(f)
    if timed_out:
        raise NucleiTimeout(
            f"nuclei не уложился в {timeout} с ({', '.join(timed_out)}): скан неполный, "
            f"сохранено частичных находок: {len(findings)}"
        )
    return findings


# ── sqlmap: реальная эксплуатация SQLi до доказательства ──────────────────
# Только ручной запуск `apex arsenal --tool sqlmap`: sqlmap не входит ни в один
# профиль orchestrate (включая deep). Флаги неразрушающие: --level 1 --risk 1,
# без --dump/--os-shell/--tamper — подтверждается управляемость запроса, данные не выгружаются.
def run_sqlmap(scope: Scope, store: Store, authorized: bool,
               targets: list[str], *, timeout: int = 600) -> list[Finding]:
    scope.assert_ready(authorized)
    if not have("sqlmap"):
        raise RuntimeError("sqlmap не установлен (brew install sqlmap).")
    findings: list[Finding] = []
    for url in targets:
        scope.guard(url)
        # --batch: без вопросов; безопасный уровень, без дампа чужих данных
        proc = subprocess.run(
            ["sqlmap", "-u", url, "--batch", "--smart", "--level", "1",
             "--risk", "1", "--flush-session", "--answers=crack=N,dict=N"],
            capture_output=True, text=True, timeout=timeout,
        )
        out = proc.stdout
        if "is vulnerable" in out or "sqlmap identified the following injection" in out.lower():
            # вытащим тип инъекции и СУБД, если sqlmap их назвал
            dbms = ""
            for marker in ("back-end DBMS:", "the back-end DBMS is"):
                if marker in out:
                    dbms = out.split(marker, 1)[1].splitlines()[0].strip()
                    break
            findings.append(Finding(
                title=f"[sqlmap] SQL injection подтверждена ({dbms or 'DBMS не назван'})",
                severity="critical",
                target=url,
                module="arsenal/sqlmap",
                description="sqlmap подтвердил инъекцию активной эксплуатацией. "
                            "Доказательство — управляемость запроса, без выгрузки чужих данных.",
                evidence=_excerpt_sqlmap(out),
                remediation="Параметризованные запросы/ORM; никакой конкатенации ввода в SQL.",
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ))
    for f in findings:
        store.add_finding(f)
    return findings


def _excerpt_sqlmap(out: str) -> str:
    """Собрать компактное доказательство из вывода sqlmap (тип инъекции, payload)."""
    keep = []
    for ln in out.splitlines():
        s = ln.strip()
        if any(k in s for k in ("Parameter:", "Type:", "Title:", "Payload:", "back-end DBMS")):
            keep.append(s)
    return "\n".join(keep[:20]) or "sqlmap подтвердил инъекцию (детали в полном логе)."
