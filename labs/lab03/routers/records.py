import sqlite3

from fastapi import APIRouter, HTTPException, Query, status

from .. import repository
from ..schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(tags=["Records"])


@router.get("/records", response_model=list[RecordRead])
def get_records(
    category_id: int | None = Query(None, gt=0),
    status: str | None = Query(None),
    min_value: float | None = Query(None, ge=0),
    q: str | None = Query(None, min_length=1, max_length=120),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    return repository.get_records_filtered(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/records/{record_id}", response_model=RecordRead)
def get_record(record_id: int):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="Некоректний id запису.")
    record = repository.get_record_by_id(record_id)
    if not record:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")
    return record


@router.post("/records", response_model=RecordRead, status_code=status.HTTP_201_CREATED)
def create_record(payload: RecordCreate):
    try:
        return repository.create_record(payload.model_dump())
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorname == "SQLITE_CONSTRAINT_FOREIGNKEY":
            raise HTTPException(status_code=404, detail="Вказана категорія не існує.")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Конфлікт даних: дублікат коду або помилка бази.",
        ) from exc


@router.put("/records/{record_id}", response_model=RecordRead)
def replace_record(record_id: int, payload: RecordReplace):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="Некоректний id запису.")
    try:
        updated = repository.update_record(record_id, payload.model_dump())
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorname == "SQLITE_CONSTRAINT_FOREIGNKEY":
            raise HTTPException(status_code=404, detail="Вказана категорія не існує.")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Конфлікт даних або дублікат коду.",
        ) from exc
    if not updated:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")
    return updated


@router.delete("/records/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: int):
    if record_id <= 0:
        raise HTTPException(status_code=422, detail="Некоректний id запису.")
    success = repository.delete_record(record_id)
    if not success:
        raise HTTPException(status_code=404, detail="Запис не знайдено.")


@router.post(
    "/records/bulk",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
)
def create_records_bulk(payload: list[RecordCreate]):
    if not payload or len(payload) > 100:
        raise HTTPException(
            status_code=422, detail="Кількість елементів пакету має бути від 1 до 100."
        )

    # Перевірка дублікатів коду всередині самого пакету
    codes = [item.code for item in payload]
    if len(codes) != len(set(codes)):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Дублікат коду всередині пакету.",
        )

    data_list = [item.model_dump() for item in payload]
    try:
        return repository.create_records_bulk(data_list)
    except sqlite3.IntegrityError as exc:
        if exc.sqlite_errorname == "SQLITE_CONSTRAINT_FOREIGNKEY":
            raise HTTPException(
                status_code=404, detail="Один із елементів містить неіснуючу категорію."
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Помилка збереження пакету: можливий дублікат унікального коду.",
        ) from exc
