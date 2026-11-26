import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .database import get_connection, initialize_database

BASE_DIR = Path(__file__).resolve().parent
SEED_PATH = BASE_DIR / "data" / "seed.json"   


def seed_database() -> None:
    initialize_database()

    if not SEED_PATH.exists():
        print(f"Файл початкових даних не знайдено: {SEED_PATH}")
        return

    data = json.loads(SEED_PATH.read_text(encoding="utf-8"))

    with closing(get_connection()) as conn:
        cursor = conn.cursor()

        # Перевірка, чи база вже заповнена
        cursor.execute("SELECT COUNT(*) FROM categories")
        if cursor.fetchone()[0] > 0:
            print(
                "База даних вже містить дані. Повторне заповнення пропущено без змін."
            )
            return

        try:
            with conn:
                # Вставка категорій з фіксованими id
                for cat in data.get("categories", []):
                    conn.execute(
                        "INSERT INTO categories (id, name) VALUES (?, ?)",
                        (cat["id"], cat["name"]),
                    )

                # Вставка записів
                for rec in data.get("records", []):
                    conn.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        ),
                    )
            print("Базу даних успішно заповнено початковими даними.")
        except sqlite3.IntegrityError as e:
            print(f"Помилка цілісності під час заповнення бази: {e}")
            raise


if __name__ == "__main__":
    seed_database()
