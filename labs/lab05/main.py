import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import AnalysisError, analyze_data, clean_records
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

VARIANT_THRESHOLD = 500  # Поріг T для варіанта 15 (Час відповіді >= 500 мс)


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    if VARIANT_NUMBER != 15:
        raise ValueError(
            f"Очікувався VARIANT_NUMBER = 15 у shared/student.py, але отримано {VARIANT_NUMBER}"
        )

    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Вхідний каталог не знайдено: {input_dir}")

    page_files = ["page_1.html", "page_2.html"]
    all_records: list[dict[str, str]] = []

    for filename in page_files:
        file_path = input_dir / filename
        if not file_path.exists() or not file_path.is_file():
            raise FileNotFoundError(f"Відсутній обов'язковий файл: {file_path}")
        try:
            html_content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Помилка кодування UTF-8 у файлі {file_path}: {exc}"
            ) from exc

        records = parse_page(html_content, filename)
        all_records.extend(records)

    raw_df = pd.DataFrame(all_records)
    clean_df, rejected_df, quality = clean_records(raw_df)
    group_summary_df, summary_data = analyze_data(
        clean_df=clean_df,
        quality=quality,
        variant=VARIANT_NUMBER,
        threshold=VARIANT_THRESHOLD,
    )

    # Перевірка цільового каталогу перед записом
    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(
                f"Шлях виводу існує, але не є каталогом: {output_dir}"
            )
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Цільовий каталог не порожній (захист від перезапису): {output_dir}"
            )
    else:
        output_dir.mkdir(parents=True, exist_ok=True)

    # Запис 4 вихідних файлів
    try:
        clean_df.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        group_summary_df.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )

        with (output_dir / "summary.json").open("w", encoding="utf-8") as f:
            json.dump(summary_data, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")
    except OSError as exc:
        raise OSError(
            f"Помилка запису файлів у {output_dir} (результат неповний): {exc}"
        ) from exc


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Лабораторна робота №5 (Варіант 15): парсинг HTML та аналіз даних."
    )
    parser.add_argument(
        "--input-dir", required=True, type=Path, help="Шлях до каталогу з HTML"
    )
    parser.add_argument(
        "--output-dir", required=True, type=Path, help="Порожній каталог результатів"
    )
    args = parser.parse_args()

    try:
        run_pipeline(args.input_dir, args.output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        ValueError,
        PageStructureError,
        AnalysisError,
        OSError,
    ) as err:
        print(f"Помилка виконання: {err}", file=sys.stderr)
        sys.exit(1)

    print(f"Успішно! Усі 4 файли збережено до каталогу: {args.output_dir}")


if __name__ == "__main__":
    main()
