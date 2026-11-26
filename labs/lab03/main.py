from contextlib import asynccontextmanager

from fastapi import FastAPI

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER  # type: ignore

from .database import initialize_database
from .routers import categories, records


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Ініціалізація бази даних під час старту застосунку
    initialize_database()
    yield


app = FastAPI(
    title="Реєстр ризиків налаштування робочих станцій (Варіант 15)",
    description=(
        "Сервіс обліку знахідок аудиту налаштувань робочих станцій. "
        "Одиниця вимірювання: score (навчальна оцінка ризику від 0 до 10 включно)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping")
def ping():
    return {"status": "ok"}


@app.get("/student")
def get_student():
    return {
        "name": STUDENT_NAME,
        "group": GROUP_NAME,
        "variant": VARIANT_NUMBER,
    }
