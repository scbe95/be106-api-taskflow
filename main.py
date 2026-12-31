from typing import Annotated

from fastapi import Query
from fastapi import Depends, FastAPI, HTTPException, status, Header, Query
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from datetime import datetime
from fastapi.middleware.cors import CORSMiddleware
import os


from database import Base, SessionLocal, engine
import models
from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
)

app = FastAPI()

raw_origins = os.getenv("CORS_ORIGINS", "")
# split on comma, strip spaces, drop empty strings, and remove trailing slashes
CORS_ORIGINS = [
    origin.strip().rstrip("/") for origin in raw_origins.split(",") if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# create tables
Base.metadata.create_all(bind=engine)


# dependency: get DB session per request
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    db: Session = Depends(get_db),
) -> models.User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing or invalid token."},
        )

    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Invalid or expired token."},
        )

    user_id = int(payload["sub"])
    user = db.query(models.User).get(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "User not found."},
        )

    return user


# ====== SCHEMAS (REQUEST/RESPONSE MODELS) =========


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    name: str | None = None


class UserResponse(BaseModel):
    id: int
    email: EmailStr

    class Config:
        orm_mode = True


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str


class TaskCreate(BaseModel):
    title: str
    description: str | None = None
    completed: bool | None = None


class TaskUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    completed: bool | None = None


class TaskOut(BaseModel):
    id: int
    title: str
    description: str | None = None
    completed: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        orm_mode = True


class PaginatedTasks(BaseModel):
    items: list[TaskOut]
    page: int
    per_page: int
    total: int
    pages: int


class TaskUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    completed: bool | None = None


# ====== ROUTES =======


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post(
    "/auth/register", status_code=status.HTTP_201_CREATED, response_model=UserResponse
)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)):
    # check if email already exits
    existing = db.query(models.User).filter(models.User.email == payload.email).first()
    if existing:
        # 400 with { code, message }
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "EMAIL_TAKEN", "message": "Email is already registered."},
        )

    user = models.User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        name=payload.name,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    return user


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "INVALID_CREDENTIALS",
                "message": "Invalid email or password.",
            },
        )

    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "INVALID_CREDENTIALS",
                "message": "Invalid email or password.",
            },
        )

    token = create_access_token({"sub": str(user.id)})

    return {"access_token": token, "token_type": "bearer"}


@app.get("/profile", response_model=UserResponse)
def get_profile(current_user: models.User = Depends(get_current_user)):
    return current_user


@app.post("/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
def create_task(
    payload: TaskCreate,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not payload.title or payload.title.strip() == "":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "INVALID_TASK", "message": "Title is required."},
        )

    task = models.Task(
        user_id=current_user.id,
        title=payload.title,
        description=payload.description,
        completed=bool(payload.completed) if payload.completed is not None else False,
    )
    db.add(task)
    db.commit()
    db.refresh(task)

    return task


@app.get("/tasks", response_model=PaginatedTasks)
def list_tasks(
    page: int = Query(1, ge=1),
    per_page: int = Query(10, ge=1, le=100),
    completed: bool | None = None,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(models.Task).filter(models.Task.user_id == current_user.id)

    if completed is not None:
        query = query.filter(models.Task.completed == completed)

    total = query.count()
    pages = (total + per_page - 1) // per_page if total > 0 else 1

    if page > pages and total > 0:
        page = pages

    offset = (page - 1) * per_page
    tasks = (
        query.order_by(models.Task.created_at.desc())
        .offset(offset)
        .limit(per_page)
        .all()
    )

    return {
        "items": tasks,
        "page": page,
        "per_page": per_page,
        "total": total,
        "pages": pages,
    }


@app.get("/tasks/{task_id}", response_model=TaskOut)
def get_task(
    task_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # look up the task by id
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    # 404 if it doesn't exist
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    # 403 if it belongs to a different user
    if task.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "FORBIDDEN",
                "message": "You are not allowed to view this task.",
            },
        )

    # 200 with the task if owner
    return task


@app.patch("/tasks/{task_id}", response_model=TaskOut)
def updated_task(
    task_id: int,
    payload: TaskUpdate,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # find the task
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    # 404 if not found
    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    # 403 if not owned by current user
    if task.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "FORBIDDEN",
                "message": "You are not allowed to update this task.",
            },
        )

    # apply partial updates
    if payload.title is not None:
        if payload.title.strip() == "":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "INVALID_TASK",
                    "message": "Title is required.",
                },
            )
        task.title = payload.title

    if payload.description is not None:
        task.description = payload.description

    if payload.completed is not None:
        task.completed = payload.completed

    db.commit()
    db.refresh(task)

    return task


@app.delete("/tasks/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_task(
    task_id: int,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "TASK_NOT_FOUND", "message": "Task not found."},
        )

    # 403 if not owned by current user
    if task.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "FORBIDDEN",
                "message": "You are not allowed to delete this task.",
            },
        )
    db.delete(task)
    db.commit()
    # 204 -> no reponse body
    return
