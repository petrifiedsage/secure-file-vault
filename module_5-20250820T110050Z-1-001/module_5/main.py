from fastapi import FastAPI, Depends, HTTPException, Form
from sqlalchemy.orm import Session
from fastapi.middleware.cors import CORSMiddleware
from database import SessionLocal, engine
from models import Base, PasswordEntry
from otp_utils import verify_totp
from datetime import datetime, timedelta
import threading
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from cryptography.fernet import Fernet
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")
if not ENCRYPTION_KEY:
    raise RuntimeError("ENCRYPTION_KEY not found in .env file")
fernet = Fernet(ENCRYPTION_KEY)

# Create DB tables
Base.metadata.create_all(bind=engine)

app = FastAPI()

app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def serve_homepage():
    return FileResponse("static/password_manager.html")

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simple in-memory session store
session_store = {
    "is_verified": False,
    "expiry": None
}

session_lock = threading.Lock()

# DB session dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.post("/verify-otp")
def verify_otp(username: str = Form(...), otp: str = Form(...)):
    if username != "testuser":
        raise HTTPException(status_code=403, detail="Unauthorized user")

    if not verify_totp(otp):
        raise HTTPException(status_code=401, detail="Invalid OTP")

    with session_lock:
        session_store["is_verified"] = True
        session_store["expiry"] = datetime.utcnow() + timedelta(minutes=5)

    return {"message": "OTP verified. Access granted for 5 minutes."}

def check_access():
    with session_lock:
        if not session_store["is_verified"] or datetime.utcnow() > session_store["expiry"]:
            session_store["is_verified"] = False
            return False
        return True

@app.post("/add-password")
def add_password(
    website: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    if not check_access():
        raise HTTPException(status_code=403, detail="Session expired. Please re-verify OTP.")

    encrypted_password = fernet.encrypt(password.encode()).decode()
    entry = PasswordEntry(website=website, username=username, password=encrypted_password)
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"message": "Password entry added."}

@app.get("/passwords")
def get_passwords(db: Session = Depends(get_db)):
    if not check_access():
        raise HTTPException(status_code=403, detail="Session expired. Please re-verify OTP.")

    entries = db.query(PasswordEntry).all()
    result = []
    for entry in entries:
        try:
            decrypted_password = fernet.decrypt(entry.password.encode()).decode()
        except Exception:
            decrypted_password = "[Decryption Error]"
        result.append({
            "id": entry.id,
            "website": entry.website,
            "username": entry.username,
            "password": decrypted_password
        })
    return result

@app.post("/delete-password")
def delete_password(entry_id: int = Form(...), db: Session = Depends(get_db)):
    if not check_access():
        raise HTTPException(status_code=403, detail="Session expired. Please re-verify OTP.")

    entry = db.query(PasswordEntry).filter_by(id=entry_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Password entry not found")

    db.delete(entry)
    db.commit()
    return {"message": "Password entry deleted."}
