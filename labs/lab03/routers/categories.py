import sqlite3

from fastapi import APIRouter, HTTPException, status

from .. import repository
from ..schemas import CategoryCreate, CategoryRead

router = APIRouter(tags=["Categories"])


@router.get("/categories", response_model=list[CategoryRead])
def get_categories():
    return repository.get_all_categories()


@router.post(
    "/categories", response_model=CategoryRead, status_code=status.HTTP_201_CREATED
)
def create_category(payload: CategoryCreate):
    try:
        return repository.create_category(payload.name)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Категорія з такою назвою вже існує або порушено обмеження.",
        ) from exc


@router.delete("/categories/{category_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_category(category_id: int):
    if category_id <= 0:
        raise HTTPException(
            status_code=422, detail="Некоректний ідентифікатор категорії."
        )

    try:
        success = repository.delete_category(category_id)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Неможливо видалити непорожню категорію.",
        ) from exc

    if not success:
        categories = repository.get_all_categories()
        exists = any(c["id"] == category_id for c in categories)
        if not exists:
            raise HTTPException(status_code=404, detail="Категорію не знайдено.")
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Неможливо видалити непорожню категорію.",
        )
