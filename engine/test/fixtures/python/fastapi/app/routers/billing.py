import stripe
from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session
from ..db import get_db
from ..auth import get_current_user

router = APIRouter(prefix="/billing")
SECRET = "whsec_fixture_only"


class TopUp(BaseModel):
    amount: int


@router.post("/charge")  # @route  weak: takes money with no sign-in, unvalidated amount, no double-submit guard
async def charge(request: Request, db: Session = Depends(get_db)):
    data = await request.json()
    intent = stripe.PaymentIntent.create(amount=data["amount"], currency="usd")
    return {"id": intent.id}


@router.post("/topup")  # @route  safe twin: signed in, validated body, idempotency key
async def topup(body: TopUp, idempotency_key: str = Header(...), user=Depends(get_current_user), db: Session = Depends(get_db)):
    stripe.PaymentIntent.create(amount=body.amount, currency="usd", idempotency_key=idempotency_key)
    return {"ok": True}


@router.post("/webhooks/stripe-unsigned")  # @route  weak: webhook trusts any sender, replays pay twice
async def hook_unsigned(request: Request):
    event = await request.json()
    return {"type": event["type"]}


@router.post("/webhooks/stripe")  # @route  safe twin: signature checked, event ids remembered
async def hook(request: Request, stripe_signature: str = Header(None)):
    payload = await request.body()
    event = stripe.Webhook.construct_event(payload, stripe_signature, SECRET)
    if already_processed(event["id"]):
        return {"ok": True}
    return {"ok": True}


@router.api_route("/plans", methods=["GET", "HEAD"])  # @route  GET summarised, HEAD has no slot
def plans():
    return []
