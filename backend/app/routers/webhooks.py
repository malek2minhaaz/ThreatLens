"""Webhook endpoints — subscribe to scan events."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import SessionLocal, get_db
from ..dependencies import get_current_user
from ..models import User, Webhook
from ..services.metadata import _blocked_target

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

# Events a subscriber can register for. "*" receives everything.
ALLOWED_EVENTS = {"scan.dangerous", "scan.completed", "*"}


def _validate_target(url: str) -> str:
    """Reject non-HTTP schemes and internal hosts (SSRF via webhook delivery)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Provide a valid HTTP(S) URL.")
    blocked = _blocked_target(parsed.hostname)
    if blocked:
        raise HTTPException(
            status_code=400,
            detail=f"Webhook target refused: {blocked}",
        )
    return url


@router.get("", summary="List your webhooks")
def list_webhooks(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    rows = (
        db.query(Webhook)
        .filter(Webhook.user_id == user.id)
        .order_by(Webhook.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": w.id,
                "url": w.url,
                "events": json.loads(w.events or "[]"),
                "is_active": w.is_active,
                "last_triggered_at": w.last_triggered_at.isoformat() if w.last_triggered_at else None,
                "created_at": w.created_at.isoformat(),
            }
            for w in rows
        ]
    }


@router.post("", summary="Create a webhook")
def create_webhook(
    payload: dict,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    url = _validate_target((payload.get("url") or "").strip())
    events = payload.get("events", ["scan.dangerous"])
    if not isinstance(events, list) or not events:
        raise HTTPException(status_code=400, detail="events must be a non-empty list.")
    if any(not isinstance(e, str) or e not in ALLOWED_EVENTS for e in events):
        raise HTTPException(
            status_code=400,
            detail=f"Unknown event type. Allowed: {', '.join(sorted(ALLOWED_EVENTS))}.",
        )
    secret = secrets.token_hex(32)
    w = Webhook(user_id=user.id, url=url, secret=secret, events=json.dumps(events))
    db.add(w)
    db.commit()
    db.refresh(w)
    return {
        "id": w.id,
        "url": w.url,
        "secret": w.secret,
        "events": events,
        "detail": "Webhook created. Sign payloads with this secret.",
    }


@router.delete("/{webhook_id}", summary="Delete a webhook")
def delete_webhook(
    webhook_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    w = db.get(Webhook, webhook_id)
    if w is None or w.user_id != user.id:
        raise HTTPException(status_code=404, detail="Webhook not found.")
    db.delete(w)
    db.commit()
    return {"detail": "Webhook deleted."}


async def fire_webhooks(user_id: int, event: str, payload: dict) -> None:
    """Deliver an event to every active webhook of `user_id` that subscribed.

    Runs as a background task with its own DB session, so request-scoped
    sessions are never reused off-request.
    """
    with SessionLocal() as db:
        rows = (
            db.query(Webhook)
            .filter(Webhook.user_id == user_id, Webhook.is_active == True)  # noqa: E712
            .all()
        )
        targets = []
        for w in rows:
            try:
                events = json.loads(w.events or "[]")
            except json.JSONDecodeError:
                events = []
            if event in events or "*" in events:
                targets.append((w.id, w.url, w.secret))

    body = json.dumps({"event": event, "data": payload}).encode()
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        for webhook_id, url, secret in targets:
            # Re-check at delivery time: DNS may have changed since creation.
            host = urlparse(url).hostname or ""
            if _blocked_target(host):
                continue
            sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            try:
                await client.post(
                    url,
                    content=body,
                    headers={
                        "Content-Type": "application/json",
                        "X-ThreatLens-Signature": sig,
                        "X-ThreatLens-Event": event,
                    },
                )
            except Exception:  # noqa: BLE001 - never let delivery break a scan
                continue
            with SessionLocal() as db:
                row = db.get(Webhook, webhook_id)
                if row is not None:
                    row.last_triggered_at = datetime.now(timezone.utc).replace(tzinfo=None)
                    db.commit()
