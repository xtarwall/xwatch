"""Fixture: a FastAPI app with planted weak spots and safe twins. @app.get("/docstring-fake") is text, not a route."""
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from .db import get_db
from .auth import get_current_user, require_admin
from .routers import billing, customers
from .models import User

app = FastAPI()
app.include_router(billing.router, prefix="/api")
app.include_router(customers.router, prefix="/api", dependencies=[Depends(get_current_user)])
pwd = CryptContext(schemes=["bcrypt"])


class LoginIn(BaseModel):
    email: str
    password: str


@app.get("/health")  # @route  safe: nothing sensitive
def health():
    return {"ok": True}


# @app.get("/commented-out") is a comment, not a route
@app.post("/auth/login")  # @route  weak: nothing limits password guessing
def login(form: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form.email).first()
    if not user or not pwd.verify(form.password, user.hashed_password):
        raise HTTPException(status_code=401)
    return {"token": make_token(user.id)}


@app.delete("/admin/users/{user_id}")  # @route  weak: an admin route anyone can call
def delete_user(user_id: int, db: Session = Depends(get_db)):
    db.query(User).filter(User.id == user_id).delete()
    db.commit()
    return {"deleted": user_id}


@app.delete("/admin/sessions/{sid}")  # @route  safe: admin role required
def end_session(sid: str, admin=Depends(require_admin), db: Session = Depends(get_db)):
    db.execute("DELETE FROM sessions WHERE id = :sid", {"sid": sid})
    return {"ok": True}


@app.websocket("/ws")  # @route  not HTTP: listed as not assessed
async def ws(socket):
    await socket.accept()
