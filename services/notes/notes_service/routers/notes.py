from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from notes_service.db import get_db
from notes_service.services.notes import create_user_note, get_user_note, list_user_notes
from notes_service.sso import require_notes_user
from sso_client import AuthenticatedUser

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter()


@router.get("/")
def home(
    user: Annotated[AuthenticatedUser, Depends(require_notes_user)],
) -> Response:
    return RedirectResponse(url="/notes", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/notes")
def notes_list(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_notes_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    notes = list_user_notes(db, owner_sub=user.sub)
    return templates.TemplateResponse(
        request=request,
        name="notes_list.html",
        context={"user": user, "notes": notes, "error": None},
    )


@router.post("/notes")
def notes_create(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_notes_user)],
    db: Annotated[Session, Depends(get_db)],
    title: Annotated[str, Form()] = "",
    body: Annotated[str, Form()] = "",
) -> Response:
    if not title.strip() or not body.strip():
        notes = list_user_notes(db, owner_sub=user.sub)
        return templates.TemplateResponse(
            request=request,
            name="notes_list.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            context={"user": user, "notes": notes, "error": "Title and body are required."},
        )

    note = create_user_note(db, owner_sub=user.sub, title=title, body=body)
    return RedirectResponse(url=f"/notes/{note.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/notes/{note_id}")
def note_detail(
    note_id: int,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_notes_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    note = get_user_note(db, note_id=note_id, owner_sub=user.sub)
    if note is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Note not found")
    return templates.TemplateResponse(
        request=request,
        name="note_detail.html",
        context={"user": user, "note": note},
    )
