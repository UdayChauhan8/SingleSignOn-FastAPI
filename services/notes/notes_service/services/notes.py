import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from notes_service.models import Note


def list_user_notes(db: Session, *, owner_sub: uuid.UUID) -> list[Note]:
    """Return all notes owned by the authenticated user, newest first."""
    return list(
        db.scalars(select(Note).where(Note.owner_sub == owner_sub).order_by(Note.id.desc())).all()
    )


def create_user_note(db: Session, *, owner_sub: uuid.UUID, title: str, body: str) -> Note:
    """Create a note owned by the authenticated user."""
    note = Note(owner_sub=owner_sub, title=title.strip(), body=body.strip())
    db.add(note)
    db.commit()
    db.refresh(note)
    return note


def get_user_note(db: Session, *, note_id: int, owner_sub: uuid.UUID) -> Note | None:
    """Fetch a single note only if it belongs to owner_sub (else None -> 404)."""
    return db.scalar(select(Note).where(Note.id == note_id, Note.owner_sub == owner_sub))
