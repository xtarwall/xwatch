from fastapi import APIRouter, Depends
from openai import OpenAI
from pydantic import BaseModel
from sqlalchemy.orm import Session
from ..db import get_db
from ..auth import get_current_user
from ..models import Customer

router = APIRouter(prefix="/customers")
client = OpenAI()
VERSION = "v1"


class Prompt(BaseModel):
    text: str


@router.get("/{customer_id}")  # @route  weak: any signed-in user reads any customer (no owner check)
def get_customer(customer_id: int, db: Session = Depends(get_db)):
    return db.get(Customer, customer_id)


@router.get("/{customer_id}/profile")  # @route  safe twin: scoped to the signed-in owner
def get_profile(customer_id: int, user=Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Customer).filter(Customer.id == customer_id, Customer.owner_id == user["id"]).first()


@router.post("/assist")  # @route  weak: AI calls with no rate limit
def assist(prompt: Prompt, user=Depends(get_current_user)):
    out = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": prompt.text}])
    return {"text": out.choices[0].message.content}


@router.get(f"/{VERSION.lower()}/export")  # @route  the path is built at run time
def export():
    return []
