"""Перевірка відповіді NVD і правило варіанта.

Функції не читають файлів, змінних середовища, не виконують HTTP-запитів,
нічого не друкують і не змінюють переданий payload.
"""

import math
from typing import Any

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


def _optional_str(container: dict[str, Any], key: str, where: str) -> str | None:
    """Відсутнє поле -> None; наявне має бути непорожнім рядком."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} має бути непорожнім рядком")
    return value


def _pick_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("cve.descriptions має бути списком")
    result = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("елемент descriptions має бути об'єктом")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError("lang і value в descriptions мають бути рядками")
        if result is None and lang == "en" and value.strip():
            result = value
    return result


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Повертає вибрану оцінку CVSS v3.1 або None, якщо оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("cve.metrics має бути словником")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise ValueError("metrics.cvssMetricV31 має бути списком")
    if not items:
        return None
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("елемент cvssMetricV31 має бути словником")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None (не знайдено).

    Формат запису:
        {
            "status": str | None,        # vulnStatus
            "description": str | None,   # перший англійський опис
            "metric": dict | None,       # вибрана оцінка cvssMetricV31 (без копіювання
                                         # не змінюється) або None, якщо оцінки немає
        }
    Для статусу Rejected або відсутнього статусу metric завжди None:
    оцінки не аналізуються.
    """
    if not isinstance(payload, dict):
        raise ValueError("відповідь має бути JSON-об'єктом")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("vulnerabilities має бути списком")
    if len(vulns) > 1:
        raise ValueError("очікувано не більше одного запису")
    if not vulns:
        return None

    item = vulns[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("елемент vulnerabilities має містити словник cve")
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    status = _optional_str(cve, "vulnStatus", "cve")
    description = _pick_description(cve)
    metric = None
    if status is not None and status != "Rejected":
        metric = _select_metric(cve)
    return {"status": status, "description": description, "metric": metric}


def _check_score(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("baseScore має бути числом")
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError("baseScore має бути скінченним числом від 0 до 10")
    return value


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта: score >= T і cvssData[field] == expected."""
    if variant not in VARIANT_RULES or isinstance(variant, bool):
        raise ValueError("невідомий номер варіанта")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report

    report["description"] = record["description"]
    report["vuln_status"] = record["status"]
    if record["status"] == "Rejected":
        report["decision"] = "rejected"
        return report
    metric = record["metric"]
    if record["status"] is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    cvss = metric.get("cvssData")
    if not isinstance(cvss, dict):
        raise ValueError("cvssData має бути словником")
    score = _check_score(cvss.get("baseScore"))
    version = _optional_str(cvss, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version має дорівнювати 3.1")
    vector = _optional_str(cvss, "vectorString", "cvssData")
    source = _optional_str(metric, "source", "metric")

    report.update(cvss_version=version, score=score, score_source=source, vector=vector)

    if field not in cvss:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise ValueError(f"недопустиме значення cvssData.{field}")
    report["observed"] = observed
    report["decision"] = (
        "review" if score >= threshold and observed == expected else "other"
    )
    return report
