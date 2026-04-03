from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, EmailStr, Field

# ============================================================
# CONFIG
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "saathi_data"
SESSIONS_DIR = DATA_DIR / "sessions"
USERS_DIR = DATA_DIR / "users"

SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
USERS_DIR.mkdir(parents=True, exist_ok=True)

SECRET_KEY = "CHANGE_THIS_TO_STRONG_SECRET"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24

# ============================================================
# FASTAPI INIT
# ============================================================
app = FastAPI(title="Saathi API", version="3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# ============================================================
# MODELS
# ============================================================
class RegisterRequest(BaseModel):
    name: str
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class StartSessionRequest(BaseModel):
    mode: Literal["new", "continue"]
    session_id: Optional[str] = None


class ChatRequest(BaseModel):
    message: str


class RenameSessionRequest(BaseModel):
    title: str


# ============================================================
# UTILS
# ============================================================
def utc_now():
    return datetime.now(timezone.utc).isoformat()


def hash_password(pw):
    return pwd_context.hash(pw)


def verify_password(pw, hashed):
    return pwd_context.verify(pw, hashed)


def create_token(data):
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)


# ============================================================
# USER STORAGE
# ============================================================
def user_path(user_id):
    return USERS_DIR / f"{user_id}.json"


def get_user_by_email(email):
    for f in USERS_DIR.glob("*.json"):
        user = json.loads(f.read_text())
        if user["email"] == email.lower():
            return user
    return None


def create_user(name, email, password):
    if get_user_by_email(email):
        raise HTTPException(400, "User exists")

    user_id = f"user_{uuid.uuid4().hex}"
    user = {
        "user_id": user_id,
        "display_name": name,
        "email": email.lower(),
        "password_hash": hash_password(password),
        "created_at": utc_now(),
    }

    user_path(user_id).write_text(json.dumps(user, indent=2))
    return user


# ============================================================
# AUTH
# ============================================================
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
    except JWTError:
        raise HTTPException(401, "Invalid token")

    path = user_path(user_id)
    if not path.exists():
        raise HTTPException(401, "User not found")

    return json.loads(path.read_text())


# ============================================================
# SESSION STORAGE
# ============================================================
def session_path(user_id, session_id):
    user_dir = SESSIONS_DIR / user_id
    user_dir.mkdir(parents=True, exist_ok=True)
    return user_dir / f"{session_id}.json"


def create_session(user_id):
    session_id = f"sess_{uuid.uuid4().hex}"
    now = utc_now()

    payload = {
        "session_id": session_id,
        "owner_id": user_id,
        "created_at": now,
        "updated_at": now,
        "messages": [],
        "meta": {"title": "New Session"},
    }

    session_path(user_id, session_id).write_text(json.dumps(payload, indent=2))
    return payload


def load_session(user_id, session_id):
    path = session_path(user_id, session_id)
    if not path.exists():
        raise HTTPException(404, "Session not found")
    return json.loads(path.read_text())


def save_session(user_id, session_id, payload):
    payload["updated_at"] = utc_now()
    session_path(user_id, session_id).write_text(json.dumps(payload, indent=2))


# ============================================================
# SAFETY
# ============================================================
HIGH_RISK = ["kill myself", "suicide", "want to die"]
SUPPORT = ["helpless", "alone", "depressed"]


def detect_safety(text):
    t = text.lower()
    for p in HIGH_RISK:
        if p in t:
            return "high_risk", True
    for p in SUPPORT:
        if p in t:
            return "supportive", False
    return "normal", False


def generate_reply(text):
    return f"I hear you. You said: {text}"


def safe_reply(text, level):
    if level == "high_risk":
        return "You matter. Please reach out to someone immediately."
    if level == "supportive":
        return "I'm here with you. Tell me more."
    return generate_reply(text)


# ============================================================
# AUTH APIs
# ============================================================
@app.post("/auth/register")
def register(payload: RegisterRequest):
    user = create_user(payload.name, payload.email, payload.password)
    token = create_token({"sub": user["user_id"]})
    return {"access_token": token, "user": user}


@app.post("/auth/login")
def login(payload: LoginRequest):
    user = get_user_by_email(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(401, "Invalid credentials")

    token = create_token({"sub": user["user_id"]})
    return {"access_token": token, "user": user}


@app.get("/auth/me")
def me(user=Depends(get_current_user)):
    return user


# ============================================================
# SESSION APIs
# ============================================================
@app.get("/sessions")
def get_sessions(user=Depends(get_current_user)):
    user_dir = SESSIONS_DIR / user["user_id"]
    sessions = []

    for f in user_dir.glob("*.json"):
        s = json.loads(f.read_text())
        sessions.append({
            "session_id": s["session_id"],
            "title": s["meta"]["title"],
            "updated_at": s["updated_at"]
        })

    return sessions


@app.post("/sessions/start")
def start_session(payload: StartSessionRequest, user=Depends(get_current_user)):
    if payload.mode == "new":
        return create_session(user["user_id"])
    return load_session(user["user_id"], payload.session_id)


@app.get("/sessions/{session_id}/messages")
def get_messages(session_id: str, user=Depends(get_current_user)):
    return load_session(user["user_id"], session_id)


@app.put("/sessions/{session_id}")
def rename(session_id: str, payload: RenameSessionRequest, user=Depends(get_current_user)):
    s = load_session(user["user_id"], session_id)
    s["meta"]["title"] = payload.title
    save_session(user["user_id"], session_id, s)
    return s


@app.delete("/sessions/{session_id}")
def delete(session_id: str, user=Depends(get_current_user)):
    session_path(user["user_id"], session_id).unlink()
    return {"message": "deleted"}


# ============================================================
# CHAT
# ============================================================
@app.post("/sessions/{session_id}/chat")
def chat(session_id: str, payload: ChatRequest, user=Depends(get_current_user)):
    s = load_session(user["user_id"], session_id)

    level, crisis = detect_safety(payload.message)

    user_msg = {
        "role": "user",
        "content": payload.message,
        "timestamp": utc_now(),
    }

    reply_text = safe_reply(payload.message, level)

    bot_msg = {
        "role": "assistant",
        "content": reply_text,
        "timestamp": utc_now(),
    }

    s["messages"].append(user_msg)
    s["messages"].append(bot_msg)

    save_session(user["user_id"], session_id, s)

    return {
        "reply": reply_text,
        "safety_level": level,
        "show_crisis_banner": crisis,
    }


# ============================================================
# ROOT
# ============================================================
@app.get("/")
def root():
    return {"message": "Saathi API running", "docs": "/docs"}