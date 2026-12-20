"""`apex quickscan <url>` — быстрый глубокий прогон по СОБСТВЕННОЙ инфраструктуре оператора.

Только для своих проектов: локальный дев-сервер, свой VPS, свой сайт. Для чужих
программ bug bounty scope по-прежнему пишется вручную под правила программы
(`apex init` → `apex --scope program.json ...`); этот модуль тот путь не трогает.

Здесь только чистые функции без сети: разбор цели, построение scope, запись файла
и получение подтверждения владения. Сам запуск — в ``cli.cmd_quickscan``.
"""
from __future__ import annotations

import getpass
import ipaddress
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from .scope import Scope, ScopeFileError

DEFAULT_RPS = 3.0
MAX_RPS = 20.0

SELF_RULES = (
    "Собственная инфраструктура оператора. Неразрушающее тестирование: без DoS, "
    "без деструктивных payload'ов, без эксфильтрации данных сверх подтверждения уязвимости."
)

WARNING = """\
============================================================================
 apex quickscan — ТОЛЬКО ДЛЯ ВАШЕЙ СОБСТВЕННОЙ ИНФРАСТРУКТУРЫ
============================================================================
 Цель: {url}
 Хост: {host}

 Команда создаст scope с "authorized": true и запустит ГЛУБОКИЙ профиль
 (recon -> web -> webvuln -> nuclei -> quality): это АКТИВНОЕ тестирование —
 на хост уйдут тестовые SQLi/XSS-payload'ы и шаблоны nuclei.

 Запускайте ТОЛЬКО если этот домен/сервер принадлежит вам (или вы его
 администрируете) и у вас есть право его тестировать. Это НЕ инструмент
 для третьих лиц — ни при каких обстоятельствах. Если адрес указывает на
 чужую компанию, чужой сайт или общий хостинг/CDN, где хост не только ваш, —
 остановитесь. Для программ bug bounty scope создаётся вручную по правилам
 программы: apex init program.json

 APEX не проверяет владение доменом. Подтверждая, вы заявляете, что хост
 ваш, и вся ответственность за запуск лежит на вас.
============================================================================"""


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_target(raw: str) -> tuple[str, str]:
    """URL или голый хост → (url, host). Без схемы: http для localhost/loopback,
    иначе https. Всё сомнительное — понятная ValueError (fail-closed)."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("не указан URL: apex quickscan https://my-site.example")
    if "://" not in text:
        guess = text.split("/")[0].rsplit(":", 1)[0].lower()
        text = f"{'http' if _is_local(guess) else 'https'}://{text}"
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"quickscan поддерживает только http/https, получено: {parsed.scheme}://")
    if parsed.username or parsed.password:
        raise ValueError(
            "уберите логин/пароль из URL (user:pass@host) — они попали бы в scope-файл и отчёт"
        )
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError(f"не удалось выделить хост из {raw!r}")
    if ":" in host:
        raise ValueError("IPv6-адреса quickscan пока не поддерживает — используйте имя хоста или IPv4")
    if "*" in host:
        raise ValueError("wildcard в quickscan не допускается: укажите один конкретный хост")
    try:
        _ = parsed.port  # urlparse валидирует номер порта лениво
    except ValueError:
        raise ValueError(f"некорректный порт в {raw!r}") from None
    url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, parsed.query, ""))
    probe = Scope(program="quickscan", authorized=True, in_scope=[host])
    if not probe.in_scope_target(url):  # страховка: scope из одного хоста обязан покрыть URL
        raise ValueError(f"не удалось построить однозначный scope для {raw!r}")
    return url, host


def safe_name(host: str) -> str:
    return re.sub(r"[^a-z0-9.-]", "_", host.lower())


def default_scope_path(host: str) -> Path:
    return Path(f"quickscan-{safe_name(host)}.json")


def default_researcher() -> str:
    try:
        return getpass.getuser()
    except Exception:  # нет USER/LOGNAME/pwd-записи — поле просто пустое
        return ""


def self_scope(host: str, url: str, *, rps: float = DEFAULT_RPS, researcher: str | None = None) -> dict:
    """Scope ровно на один хост: без wildcard-поддоменов (shared-хостинг/CDN)."""
    return {
        "_comment": (
            f"Создано apex quickscan {time.strftime('%Y-%m-%d %H:%M:%S')} для {url}. "
            "Оператор подтвердил, что это его собственная инфраструктура. "
            "Не используйте этот файл для чужих целей."
        ),
        "program": f"quickscan: {host} (собственная инфраструктура)",
        "platform": "self",
        "authorized": True,
        "researcher": default_researcher() if researcher is None else researcher,
        "rate_limit_rps": rps,
        "in_scope": [host],
        "out_of_scope": [],
        "rules": SELF_RULES,
    }


def ensure_writable(path: Path, *, force: bool = False) -> None:
    """Проверка до вопроса о владении: если файл всё равно не будет записан,
    оператора не нужно ни спрашивать, ни пугать предупреждением впустую."""
    if path.is_symlink():
        raise ScopeFileError(f"{path} — символическая ссылка; quickscan не пишет через симлинки")
    if path.exists() and not force:
        raise ScopeFileError(
            f"scope-файл уже существует: {path.resolve()}\n"
            "  quickscan не перезаписывает его без --force. Варианты:\n"
            "  • перезаписать: добавьте --force;\n"
            f"  • переиспользовать: apex --scope {path} --i-am-authorized "
            "orchestrate --profile deep --allow-active --target <URL>"
        )
    if path.is_dir():
        raise ScopeFileError(f"по этому пути папка, а не файл: {path.resolve()}")


def write_scope(path: Path, data: dict, *, force: bool = False) -> Path:
    """Без --force существующий файл не трогаем (exclusive create, симлинки не
    разыменовываются). С --force перезаписываем обычный файл, но не симлинк."""
    ensure_writable(path, force=force)
    content = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    try:
        with path.open("w" if force else "x", encoding="utf-8") as fh:
            fh.write(content)
    except FileExistsError:
        raise ScopeFileError(f"scope-файл уже существует: {path.resolve()} (нужен --force)") from None
    except OSError as e:
        raise ScopeFileError(f"не удалось записать {path.resolve()}: {e.strerror or e}") from None
    return path


def _stdin_is_tty() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _read_line(prompt: str) -> str:
    return input(prompt)


def confirm_ownership(host: str, *, assume_yes: bool) -> None:
    """Подтверждение владения. Без него — PermissionError (exit 3), ничего не создаётся.

    Интерактивно нужно ввести имя хоста целиком: это заставляет прочитать, какой
    именно хост будет атакован, и ловит опечатку в URL, ведущую на чужой домен.
    """
    if assume_yes:
        print(f"[quickscan] владение {host} подтверждено флагом --yes-i-own-this")
        return
    if not _stdin_is_tty():
        raise PermissionError(
            "нет подтверждения владения: stdin не интерактивный. Если хост ваш, "
            "запустите с флагом --yes-i-own-this; scope не создан, сканирование не запускалось"
        )
    try:
        answer = _read_line(f"Если {host} — ваш собственный хост, введите его имя для подтверждения: ")
    except EOFError:
        answer = ""
    if answer.strip().lower().rstrip(".") != host:
        raise PermissionError(
            "подтверждение не получено (введённое имя не совпало с хостом) — "
            "scope не создан, сканирование не запускалось"
        )
