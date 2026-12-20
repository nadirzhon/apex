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

# Поля, без которых scope-файл не принимается. Значения не подставляются
# молча: отсутствие поля — понятная ошибка с именем поля.
REQUIRED_FIELDS = ("authorized", "in_scope")

_FIELD_HINTS = {
    "authorized": (
        '"authorized": true — только если вам разрешено тестировать программу '
        "(вы приняли её правила на платформе или есть письменное разрешение); "
        'иначе "authorized": false'
    ),
    "in_scope": (
        '"in_scope": ["*.example.com"] — домены/приложения из раздела Scope '
        "страницы программы (HackerOne, Bugcrowd и т.п.)"
    ),
}


class ScopeFileError(ValueError):
    """Scope-файл нельзя использовать; сообщение рассчитано на человека."""


class ScopeFileNotFoundError(ScopeFileError, FileNotFoundError):
    """Scope-файл не найден по указанному пути."""


def _not_found_message(path: Path) -> str:
    return (
        f"scope-файл не найден: {path.resolve()}\n"
        f"  текущая директория: {Path.cwd()}\n"
        "  • проверьте, что вы в нужной папке (pwd) и путь в --scope указан верно\n"
        "    (по умолчанию apex ищет program.json в текущей директории);\n"
        f"  • нет файла? создайте шаблон: apex init {path}"
    )


def _json_error_message(path: Path, text: str, err: json.JSONDecodeError) -> str:
    where = path.resolve()
    if not text.strip():
        return (
            f"scope-файл пуст: {where}\n"
            "  заполните его или создайте шаблон заново: apex init <новый-путь>"
        )
    lines = text.splitlines()
    excerpt = ""
    if 1 <= err.lineno <= len(lines):
        line = lines[err.lineno - 1].expandtabs(1)
        col = max(err.colno - 1, 0)
        if len(line) > 120:  # длинные строки показываем окном вокруг ошибки
            start = max(col - 60, 0)
            line, col = line[start:start + 120], col - start
        excerpt = f"\n    {line}\n    {' ' * col}^"
    return (
        f"scope-файл не является корректным JSON: {where}\n"
        f"  строка {err.lineno}, столбец {err.colno}: {err.msg}{excerpt}\n"
        "  частые причины: запятая перед } или ], одинарные кавычки вместо двойных,\n"
        "  комментарии // или /* */ (в JSON их нет), пропущенная запятая между полями"
    )


def _read_scope_json(path: Path) -> dict:
    """Читает scope-файл и возвращает объект; любая проблема — ScopeFileError."""
    if not path.exists():
        raise ScopeFileNotFoundError(_not_found_message(path))
    if path.is_dir():
        raise ScopeFileError(
            f"по пути scope-файла лежит папка, а не файл: {path.resolve()}\n"
            "  укажите JSON-файл, например: --scope program.json"
        )
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ScopeFileError(
            f"scope-файл не в кодировке UTF-8: {path.resolve()}\n"
            "  пересохраните его как UTF-8 (обычный JSON-файл)"
        ) from None
    except OSError as e:
        raise ScopeFileError(
            f"не удалось прочитать scope-файл {path.resolve()}: {e.strerror or e}"
        ) from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ScopeFileError(_json_error_message(path, text, e)) from None
    if not isinstance(data, dict):
        kind = {list: "список [...]", str: "строка", bool: "true/false", type(None): "null"}.get(
            type(data), "число"
        )
        raise ScopeFileError(
            f"scope-файл должен содержать JSON-объект {{...}}, а в нём {kind}: "
            f"{path.resolve()}\n  шаблон правильного формата: apex init <новый-путь>"
        )
    missing = [f for f in REQUIRED_FIELDS if data.get(f) is None]
    if missing:
        names = ", ".join(f'"{f}"' for f in missing)
        noun = "обязательного поля" if len(missing) == 1 else "обязательных полей"
        hints = "\n".join(f"  • {_FIELD_HINTS[f]}" for f in missing)
        raise ScopeFileError(
            f"в scope-файле {path.resolve()} нет {noun} {names}\n{hints}"
        )
    return data


def scope_template() -> dict:
    """Шаблон scope-файла для `apex init`.

    Безопасен по умолчанию: authorized=false (трафик не пойдёт, пока оператор
    сам не подтвердит право на тестирование), а плейсхолдеры используют
    зарезервированный TLD .example (RFC 2606), который никогда не резолвится.
    Ключи `_comment*` движок игнорирует.
    """
    return {
        "_comment": (
            "Шаблон scope-файла APEX. Заполните поля по странице программы bug bounty "
            "(HackerOne: вкладка Scope и Policy; Bugcrowd: Scope/Targets и Program brief). "
            "Ключи, начинающиеся с _comment, APEX игнорирует — их можно удалить."
        ),
        "_comment_program": "Название программы, как оно указано на платформе.",
        "program": "REPLACE ME: название программы",
        "_comment_platform": "hackerone, bugcrowd, intigriti, yeswehack или pentest (по договору).",
        "platform": "hackerone",
        "_comment_authorized": (
            "Поставьте true ТОЛЬКО когда убедились, что вам разрешено тестировать эту программу "
            "(вы приняли её правила на платформе или у вас есть письменное разрешение владельца). "
            "Пока здесь false, APEX откажется отправлять трафик; для запуска также нужен "
            "флаг --i-am-authorized."
        ),
        "authorized": False,
        "_comment_researcher": "Ваш ник на платформе — попадёт в отчёт.",
        "researcher": "",
        "_comment_rate_limit_rps": (
            "Максимум запросов в секунду на хост. Возьмите из правил программы; "
            "если лимит не указан, оставьте 2 или меньше."
        ),
        "rate_limit_rps": 2,
        "_comment_in_scope": (
            "Вставьте сюда домены/приложения из раздела In Scope (Assets/Targets) страницы программы. "
            "*.site.com покрывает и поддомены, и сам site.com. Значения ниже — плейсхолдеры, замените их."
        ),
        "in_scope": ["*.target.example", "api.target.example"],
        "_comment_out_of_scope": (
            "Скопируйте раздел Out of Scope программы. Out of scope всегда важнее in_scope."
        ),
        "out_of_scope": ["blog.target.example"],
        "_comment_rules": "Кратко перепишите ограничения из Policy программы (DoS, соц.инженерия и т.п.).",
        "rules": "No DoS. No social engineering. Non-destructive testing only.",
    }


def write_template(path: str | Path) -> Path:
    """Создаёт шаблон scope-файла; существующий файл никогда не перезаписывается."""
    p = Path(path)
    content = json.dumps(scope_template(), ensure_ascii=False, indent=2) + "\n"
    try:
        # режим "x" — атомарное «создать, только если нет» (и не идёт по симлинкам)
        with p.open("x", encoding="utf-8") as fh:
            fh.write(content)
    except FileExistsError:
        raise ScopeFileError(
            f"файл уже существует: {p.resolve()}\n"
            "  apex init не перезаписывает файлы. Укажите другой путь\n"
            "  (например: apex init my-program.json) или удалите/переименуйте старый файл вручную."
        ) from None
    except FileNotFoundError:
        raise ScopeFileError(
            f"папка для файла не существует: {p.resolve().parent}\n"
            "  создайте её или укажите путь в существующей папке"
        ) from None
    except IsADirectoryError:
        raise ScopeFileError(f"по этому пути папка, а не файл: {p.resolve()}") from None
    except OSError as e:
        raise ScopeFileError(f"не удалось создать {p.resolve()}: {e.strerror or e}") from None
    return p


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
        data = _read_scope_json(p)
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
