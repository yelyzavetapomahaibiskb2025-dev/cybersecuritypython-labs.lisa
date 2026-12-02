import math
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}


class AnalysisError(Exception):
    """Помилка під час аналізу або обчислення статистик."""


def _is_valid_date(date_str: str) -> bool:
    if len(date_str) != 10 or date_str[4] != "-" or date_str[7] != "-":
        return False
    try:
        date.fromisoformat(date_str)
        return True
    except ValueError:
        return False


def _parse_non_negative_float(raw_val: str) -> float | None:
    cleaned = raw_val.strip().replace(",", ".")
    if not cleaned:
        return None
    try:
        val = float(cleaned)
    except ValueError:
        return None
    if not math.isfinite(val) or val < 0:
        return None
    return val


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    raw_count = len(raw_df)
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for _, row in raw_df.iterrows():
        rec = row.to_dict()
        record_id = str(rec.get("record_id", "")).strip()
        observed_at = str(rec.get("observed_at", "")).strip()
        group = str(rec.get("group", "")).strip()
        x_raw = str(rec.get("x", "")).strip()
        y_raw = str(rec.get("y", "")).strip()

        # 1. Перевірка обов'язкових полів
        if not record_id:
            rejected_rows.append({**rec, "reason": "Порожній або відсутній record_id"})
            continue
        if not _is_valid_date(observed_at):
            rejected_rows.append(
                {**rec, "reason": f"Некоректна дата observed_at: '{observed_at}'"}
            )
            continue
        if group not in ALLOWED_GROUPS:
            rejected_rows.append(
                {**rec, "reason": f"Недопустиме значення group: '{group}'"}
            )
            continue

        # 2. Перевірка x та y
        x_num = _parse_non_negative_float(x_raw)
        if x_num is None:
            rejected_rows.append({**rec, "reason": f"Некоректне значення x: '{x_raw}'"})
            continue

        if y_raw == "":
            y_num = np.nan
        else:
            parsed_y = _parse_non_negative_float(y_raw)
            if parsed_y is None:
                rejected_rows.append(
                    {**rec, "reason": f"Некоректне значення y: '{y_raw}'"}
                )
                continue
            y_num = parsed_y

        valid_rows.append(
            {
                "source_file": rec["source_file"],
                "card_index": int(rec["card_index"]),
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_num,
                "y": y_num,
            }
        )

    rejected_columns = [
        "source_file",
        "card_index",
        "record_id",
        "observed_at",
        "group",
        "x",
        "y",
        "reason",
    ]
    rejected_df = pd.DataFrame(rejected_rows, columns=rejected_columns)

    clean_columns = [
        "source_file",
        "card_index",
        "record_id",
        "observed_at",
        "group",
        "x",
        "y",
    ]
    valid_df = pd.DataFrame(valid_rows, columns=clean_columns)

    if valid_df.empty:
        raise AnalysisError("Після очищення не залишилося жодного придатного рядка.")

    before_dedup = len(valid_df)
    clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").reset_index(
        drop=True
    )
    duplicate_count = before_dedup - len(clean_df)

    quality = {
        "raw_count": int(raw_count),
        "rejected_count": len(rejected_df),
        "duplicate_count": int(duplicate_count),
        "clean_count": len(clean_df),
        "missing_y_count": int(clean_df["y"].isna().sum()),
    }

    assert (
        quality["raw_count"]
        == quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    ), "Порушено баланс кількості записів!"

    return clean_df, rejected_df, quality


def _compute_correlation(df: pd.DataFrame) -> dict[str, Any]:
    paired = df[df["x"].notna() & df["y"].notna()]
    pairs_count = len(paired)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = paired["x"].to_numpy(dtype=float)
    y_arr = paired["y"].to_numpy(dtype=float)

    if np.ptp(x_arr) == 0 or np.ptp(y_arr) == 0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    res = pearsonr(x_arr, y_arr)
    r_val = float(res.statistic)

    if not math.isfinite(r_val):
        raise AnalysisError(
            "Коефіцієнт кореляції Пірсона повернув нескінченне або NaN значення."
        )

    return {"pairs": pairs_count, "r": r_val, "status": "ok"}


def analyze_data(
    clean_df: pd.DataFrame,
    quality: dict[str, int],
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    # 1. Групове зведення
    summary_rows: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        rows_cnt = len(grp)
        known_series = grp["y"].dropna()
        known_cnt = len(known_series)
        missing_cnt = rows_cnt - known_cnt

        if known_cnt == 0:
            mean_val = np.nan
            median_val = np.nan
            above_cnt = 0
        else:
            mean_val = float(known_series.mean())
            median_val = float(known_series.median())
            above_cnt = int((known_series >= threshold).sum())

        summary_rows.append(
            {
                "group": group_name,
                "rows": rows_cnt,
                "known_y": known_cnt,
                "missing_y": missing_cnt,
                "mean_y": mean_val,
                "median_y": median_val,
                "above_count": above_cnt,
            }
        )

    group_summary_df = (
        pd.DataFrame(summary_rows).sort_values("group").reset_index(drop=True)
    )

    # 2. Обчислення NumPy для всього набору
    all_known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if len(all_known_y) == 0:
        numpy_summary = {"mean_y": None, "std_y": None}
    else:
        if not np.all(np.isfinite(all_known_y)):
            raise AnalysisError("Масив відомих значень y містить нескінченні числа.")
        mean_np = float(np.mean(all_known_y))
        std_np = float(np.std(all_known_y, ddof=0))
        if not (math.isfinite(mean_np) and math.isfinite(std_np)):
            raise AnalysisError(
                "Помилка обчислення mean або std у NumPy (NaN або Inf)."
            )
        numpy_summary = {"mean_y": mean_np, "std_y": std_np}

    # 3. Кореляція
    overall_corr = _compute_correlation(clean_df)
    by_group_corr: dict[str, Any] = {}
    for group_name, grp in clean_df.groupby("group", sort=True):
        by_group_corr[str(group_name)] = _compute_correlation(grp)

    summary_json = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }

    return group_summary_df, summary_json
