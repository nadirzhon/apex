"""Scope-движок — сердце APEX и главный предохранитель.

APEX не отправит НИ ОДНОГО запроса к цели, пока она не подтверждена как
входящая в scope авторизованной программы bug bounty. Fail-closed: любое
сомнение — запрет.

Формат scope-файла (JSON):
{
  "program": "Example Corp VDP",
  "platform": "hackerone",
  "authorized": true,
  "researcher": "nadirzhon",
  "rate_limit_rps": 2,
  "in_scope":  ["*.example.com", "api.example.com", "com.example.app"],
  "out_of_scope": ["blog.example.com", "*.dev.example.com"],
  "rules": "No DoS. No social engineering. Non-destructive testing only."
}
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse


def _parse_authorized(value: object, path: Path) -> bool:
    """Только настоящий JSON-boolean. Строка "false" не должна стать True через bool()."""
    if isinstance(value, bool):
        return value
    raise ValueError(
        f'scope-файл {path}: поле "authorized" должно быть true или false (JSON-boolean, '
        f"без кавычек), получено {type(value).__name__}: {json.dumps(value, ensure_ascii=False)}"
    )


def _parse_patterns(data: dict, key: str, path: Path) -> list[str]:
    """in_scope/out_of_scope — строго список строк.

    Строка вместо списка иначе итерируется посимвольно: "blog.a.example" превращается
    в паттерны 'b', 'l', ... и реальный домен молча выпадает из исключений.
    """
    value = data.get(key, [])
    if not isinstance(value, list):
        raise ValueError(
            f'scope-файл {path}: поле "{key}" должно быть списком строк (JSON array), например '
            f'["example.com"], получено {type(value).__name__}: {json.dumps(value, ensure_ascii=False)}'
        )
    bad = [item for item in value if not isinstance(item, str)]
    if bad:
        raise ValueError(
            f'scope-файл {path}: поле "{key}" должно содержать только строки, '
            f"найдено {type(bad[0]).__name__}: {json.dumps(bad[0], ensure_ascii=False)}"
        )
    return [s.strip().lower() for s in value]


@dataclass
class Scope:
    program: str
    authorized: bool = False
    researcher: str = ""
    platform: str = ""
    rate_limit_rps: float = 2.0
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    rules: str = ""
    _path: str = ""

    # ── загрузка ──────────────────────────────────────────────────────────
    @classmethod
    def load(cls, path: str | Path) -> Scope:
        p = Path(path)
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(
                f"scope-файл {p}: ожидается JSON-объект {{...}}, получено {type(data).__name__}"
            )
        return cls(
            program=data.get("program", ""),
            authorized=_parse_authorized(data.get("authorized", False), p),
            researcher=data.get("researcher", ""),
            platform=data.get("platform", ""),
            rate_limit_rps=float(data.get("rate_limit_rps", 2.0)),
            in_scope=_parse_patterns(data, "in_scope", p),
            out_of_scope=_parse_patterns(data, "out_of_scope", p),
            rules=data.get("rules", ""),
            _path=str(p),
        )

    # ── проверка авторизации ──────────────────────────────────────────────
    def assert_ready(self, authorized_flag: bool) -> None:
        """Бросает PermissionError, если движок не готов отправлять трафик."""
        if not self.in_scope:
            raise PermissionError("scope пуст: in_scope не задан")
        if not self.authorized:
            raise PermissionError(
                "scope не помечен authorized:true — подтвердите право на "
                "тестирование этой программы в scope-файле"
            )
        if not authorized_flag:
            raise PermissionError(
                "нет флага --i-am-authorized — запуск разрешён только при "
                "явном подтверждении оператора"
            )

    # ── принадлежность цели ──────────────────────────────────────────────
    @staticmethod
    def _host_of(target: str) -> str:
        t = target.strip().lower()
        if "://" in t:
            t = urlparse(t).hostname or ""
        # обрезать порт/путь для голого host
        t = t.split("/")[0].split(":")[0]
        return t

    def _matches(self, host: str, patterns: list[str]) -> bool:
        for pat in patterns:
            # wildcard-домен *.example.com покрывает и сам example.com
            if pat.startswith("*."):
                base = pat[2:]
                if host == base or host.endswith("." + base):
                    return True
            elif fnmatch.fnmatch(host, pat) or host == pat:
                return True
        return False

    def is_apk_in_scope(self, package: str) -> bool:
        pkg = package.strip().lower()
        # мобильные пакеты вида com.example.app сверяем как строки/паттерны
        if self._matches(pkg, self.out_of_scope):
            return False
        return self._matches(pkg, self.in_scope)

    def in_scope_target(self, target: str) -> bool:
        """True только если host входит в in_scope и НЕ в out_of_scope."""
        host = self._host_of(target)
        if not host:
            # возможно, это идентификатор пакета мобильного приложения
            return self.is_apk_in_scope(target)
        if self._matches(host, self.out_of_scope):
            return False
        return self._matches(host, self.in_scope)

    def guard(self, target: str) -> None:
        """Бросает PermissionError, если цель вне scope."""
        if not self.in_scope_target(target):
            raise PermissionError(
                f"цель '{target}' ВНЕ scope программы «{self.program}» — отказ"
            )

    def summary(self) -> str:
        return (
            f"программа: {self.program or '—'} ({self.platform or '—'})\n"
            f"authorized: {self.authorized}  researcher: {self.researcher or '—'}\n"
            f"in_scope: {', '.join(self.in_scope) or '—'}\n"
            f"out_of_scope: {', '.join(self.out_of_scope) or '—'}\n"
            f"rate_limit: {self.rate_limit_rps} rps\n"
            f"rules: {self.rules or '—'}"
        )
