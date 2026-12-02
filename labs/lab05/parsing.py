from bs4 import BeautifulSoup


class PageStructureError(Exception):
    """Помилка структури HTML-сторінки."""


def parse_page(html: str, source_file: str) -> list[dict[str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise PageStructureError(
            f"Відсутній контейнер main#measurements у файлі {source_file}"
        )

    cards = container.select("article.measurement")
    if not cards:
        raise PageStructureError(
            f"Не знайдено жодної картки article.measurement у файлі {source_file}"
        )

    records: list[dict[str, str]] = []
    for index, card in enumerate(cards, start=1):
        record_id = (card.get("data-id") or "").strip()

        time_el = card.select_one("time")
        observed_at = (time_el.get("datetime") or "").strip() if time_el else ""

        group_el = card.select_one(".group")
        group = group_el.get_text(" ", strip=True) if group_el else ""

        x_el = card.select_one(".x")
        x_val = x_el.get_text(" ", strip=True) if x_el else ""

        y_el = card.select_one(".y")
        y_val = y_el.get_text(" ", strip=True) if y_el else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": str(index),
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )

    return records
