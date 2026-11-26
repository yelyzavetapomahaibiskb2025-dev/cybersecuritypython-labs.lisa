"""CLI: перегляд запису NVD за ідентифікатором CVE і формування JSON-звіту."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def cve_id_type(value: str) -> str:
    """Тип для argparse: повний збіг із шаблоном CVE, з урахуванням регістру."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError("очікується формат CVE-РРРР-NNNN")
    return value


def load_response(path: Path) -> Any:
    """Читає локальну відповідь NVD з UTF-8 JSON-файла."""
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Перегляд запису CVE у NVD")
    parser.add_argument(
        "--cve", required=True, type=cve_id_type, help="ідентифікатор CVE"
    )
    parser.add_argument("--input", type=Path, help="локальний JSON-файл відповіді NVD")
    return parser.parse_args(argv)


def error(message: str) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    """Точка входу; повертає код завершення 0, 1 або 2."""
    variant = VARIANT_NUMBER
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not 1 <= variant <= 15
    ):
        print(
            "Помилка: VARIANT_NUMBER має бути цілим числом від 1 до 15", file=sys.stderr
        )
        return 2

    args = parse_args(argv)

    if args.input is not None:
        payload, code = read_local(args.input)
    else:
        payload, code = read_remote(args.cve)
    if code != 0:
        return code

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        return error(f"некоректна структура даних: {exc}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def read_local(path: Path) -> tuple[Any, int]:
    """Читає файл і повертає (payload, 0) або (None, 1) з повідомленням у stderr."""
    try:
        return load_response(path), 0
    except FileNotFoundError:
        return None, error(f"файл не знайдено: {path}")
    except UnicodeDecodeError:
        return None, error("файл не є коректним UTF-8")
    except json.JSONDecodeError:
        return None, error("файл містить некоректний JSON")
    except OSError:
        return None, error(f"не вдалося прочитати файл: {path}")


def read_remote(cve_id: str) -> tuple[Any, int]:
    """Виконує запит до NVD і повертає (payload, 0) або (None, 1)."""
    try:
        return api_client.fetch_response(cve_id), 0
    except requests.exceptions.Timeout:
        return None, error("перевищено час очікування відповіді NVD")
    except requests.exceptions.ConnectionError:
        return None, error("не вдалося з'єднатися з NVD")
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        return None, error(f"NVD повернув HTTP-помилку зі статусом {status}")
    except api_client.UnexpectedStatusError as exc:
        return None, error(f"неочікуваний HTTP-статус {exc.status_code}")
    except requests.exceptions.JSONDecodeError:
        return None, error("відповідь NVD не є коректним JSON")
    except requests.exceptions.RequestException:
        return None, error("помилка під час HTTP-запиту до NVD")


if __name__ == "__main__":
    raise SystemExit(main())
