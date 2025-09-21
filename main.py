from fastapi import FastAPI, HTTPException
from datetime import datetime, timedelta
import secrets, hashlib, sqlite3

app = FastAPI(title="API Key Expiration MVP")

conn = sqlite3.connect("keys.db", check_same_thread=False)
cursor = conn.cursor()
cursor.execute("""
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    key_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL
)
""")
conn.commit()

def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


@app.post("/generate_key/{user_id}")
def generate_key(user_id: int, ttl_days: int = 1): 
    raw_key = secrets.token_urlsafe(16)
    expires_at = (datetime.utcnow() + timedelta(days=ttl_days)).isoformat()
    cursor.execute("INSERT INTO api_keys (user_id, key_hash, expires_at) VALUES (?, ?, ?)",
                   (user_id, hash_key(raw_key), expires_at))
    conn.commit()
    return {"api_key": raw_key, "expires_at": expires_at}


def validate_api_key(raw_key: str):
    key_hash = hash_key(raw_key)
    cursor.execute("SELECT expires_at FROM api_keys WHERE key_hash=?", (key_hash,))
    row = cursor.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid API Key")
    if datetime.fromisoformat(row[0]) < datetime.utcnow():
        raise HTTPException(status_code=401, detail="Expired API Key")
    return True

@app.get("/secure-data")
def secure_data(api_key: str):
    validate_api_key(api_key)
    return {"message": "Access granted, here is secure data"}


@app.get("/expiring-keys")
def expiring_keys(days: int = 1):
    upcoming = (datetime.utcnow() + timedelta(days=days)).isoformat()
    cursor.execute("SELECT user_id, expires_at FROM api_keys WHERE expires_at <= ?", (upcoming,))
    rows = cursor.fetchall()
    return {"expiring_keys": rows}
