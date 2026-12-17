"""Feedback from users: "real attack" / "false alarm" on a flagged visitor, and a free comment with a rating.

Verdicts are the labelled real-world data the models cannot get anywhere else. They are stored per user and
per investigation (and go when either is deleted), and are used to improve the models only when the user ticked
the consent box (db.feedback_export).
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from backend.app.auth import get_auth, require_user

router = APIRouter()

MAX_NOTE = 1000
MAX_FEEDBACK_PER_DAY = 200  # per account, so nobody can fill the disk


class FeedbackIn(BaseModel):
    verdict: str = Field(pattern="^(attack|false_alarm|comment)$")
    investigation_id: Optional[int] = None
    visitor: Optional[str] = Field(default=None, max_length=64)  # the address of the flagged visitor
    rating: Optional[int] = Field(default=None, ge=1, le=5)
    note: str = Field(default="", max_length=MAX_NOTE)
    consent: bool = False  # may this be used to improve the models?


@router.post("/api/feedback", status_code=201)
def send_feedback(body: FeedbackIn, user=Depends(require_user)):
    store = get_auth().store
    if body.verdict != "comment" and not (body.investigation_id and body.visitor):
        raise HTTPException(400, "A verdict needs the investigation and the visitor it is about.")
    if body.verdict == "comment" and not (body.note.strip() or body.rating):
        raise HTTPException(400, "Write a comment or give a rating.")
    if body.investigation_id is not None and store.investigation(user["id"], body.investigation_id) is None:
        raise HTTPException(404, "No such investigation.")  # also stops writing on other users' investigations
    if store.feedback_count_today(user["id"]) >= MAX_FEEDBACK_PER_DAY:
        raise HTTPException(429, "That is a lot of feedback for one day. Thank you, try again tomorrow.")
    fid = store.save_feedback(
        user["id"], body.investigation_id, body.visitor, body.verdict, body.rating, body.note.strip(), body.consent
    )
    return {"id": fid}


@router.get("/api/investigations/{inv_id}/feedback")
def feedback_of(inv_id: int, user=Depends(require_user)):
    """The verdicts this user already gave on one investigation, so the page can show them."""
    return {"verdicts": get_auth().store.feedback_for(user["id"], inv_id)}
