from fastapi import FastAPI, UploadFile, File, HTTPException, Header, Depends
from fastapi.responses import Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import json
import os
import uuid
from datetime import datetime
from security import (
    get_hash, encrypt_data, decrypt_data,
    hash_password, verify_password, create_token, decode_token
)

app = FastAPI(title="SV Vault — Chunk Deduplication API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

STORAGE_DIR = "storage"
DB_FILE = "database.json"
USERS_FILE = "users.json"
CHUNK_SIZE = 64 * 1024  # 64 KB chunks

os.makedirs(STORAGE_DIR, exist_ok=True)
for path, default in [(DB_FILE, []), (USERS_FILE, {})]:
    if not os.path.exists(path):
        with open(path, "w") as f:
            json.dump(default, f)

def load_json(path):
    with open(path, "r") as f:
        return json.load(f)

def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

class AuthRequest(BaseModel):
    username: str
    password: str

def get_current_user(authorization: str = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid token")
    token = authorization.split(" ", 1)[1]
    username = decode_token(token)
    if not username:
        raise HTTPException(status_code=401, detail="Token expired or invalid")
    return username

@app.get("/")
def home():
    return {"status": "SV Vault — Chunk Deduplication API is running"}

@app.post("/register")
def register(req: AuthRequest):
    username = req.username.strip().lower()
    if len(username) < 3 or len(req.password) < 4:
        raise HTTPException(status_code=400, detail="Username >= 3 chars, password >= 4 chars required")
    users = load_json(USERS_FILE)
    if username in users:
        raise HTTPException(status_code=400, detail="Username already exists")
    users[username] = hash_password(req.password)
    save_json(USERS_FILE, users)
    return {"message": "Registration successful", "token": create_token(username), "username": username}

@app.post("/login")
def login(req: AuthRequest):
    username = req.username.strip().lower()
    users = load_json(USERS_FILE)
    if username not in users or not verify_password(req.password, users[username]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"message": "Login successful", "token": create_token(username), "username": username}

@app.get("/files")
def list_files(user: str = Depends(get_current_user)):
    db = load_json(DB_FILE)
    user_files = [item for item in db if item["owner"] == user]

    unique_chunks = {}
    total_logical = 0
    for item in db:
        total_logical += item["size"]
        for c in item["chunks"]:
            unique_chunks[c["hash"]] = c["size"]

    total_physical = sum(unique_chunks.values())
    saved_bytes = total_logical - total_physical

    return {
        "files": user_files,
        "stats": {
            "total_files": len(user_files),
            "unique_chunks": len(unique_chunks),
            "logical_size": total_logical,
            "physical_size": total_physical,
            "saved_bytes": saved_bytes,
            "dedup_ratio": round((saved_bytes / total_logical) * 100, 1) if total_logical > 0 else 0
        }
    }

@app.post("/upload")
async def upload_file(file: UploadFile = File(...), user: str = Depends(get_current_user)):
    content = await file.read()
    chunks_meta = []
    new_chunks = 0
    dedup_chunks = 0

    for i in range(0, len(content), CHUNK_SIZE):
        chunk = content[i:i + CHUNK_SIZE]
        chunk_hash = get_hash(chunk)
        chunk_path = os.path.join(STORAGE_DIR, f"{chunk_hash}.chunk")

        if os.path.exists(chunk_path):
            dedup_chunks += 1
        else:
            with open(chunk_path, "wb") as f:
                f.write(encrypt_data(chunk))
            new_chunks += 1

        chunks_meta.append({"hash": chunk_hash, "size": len(chunk)})

    if len(content) == 0:
        chunks_meta = []

    db = load_json(DB_FILE)

    # Same user uploaded exact same file again -> prevent duplicate entry
    new_hashes = [c["hash"] for c in chunks_meta]
    existing_same = next(
        (
            item for item in db
            if item["owner"] == user
            and item["filename"] == file.filename
            and [c["hash"] for c in item["chunks"]] == new_hashes
        ),
        None
    )
    if existing_same:
        return {
            "message": "Duplicate file detected! Existing encrypted chunks reused — no duplicate saved.",
            "record": existing_same
        }

    record = {
        "id": str(uuid.uuid4())[:8],
        "owner": user,
        "filename": file.filename,
        "size": len(content),
        "total_chunks": len(chunks_meta),
        "new_chunks": new_chunks,
        "dedup_chunks": dedup_chunks,
        "chunks": chunks_meta,
        "uploaded_at": datetime.now().strftime("%Y-%m-%d %H:%M")
    }

    db.append(record)
    save_json(DB_FILE, db)

    return {
        "message": f"Uploaded! {new_chunks} new chunks encrypted, {dedup_chunks} chunks deduplicated.",
        "record": record
    }

@app.get("/download/{file_id}")
def download_file(file_id: str, user: str = Depends(get_current_user)):
    db = load_json(DB_FILE)
    record = next((item for item in db if item["id"] == file_id and item["owner"] == user), None)
    if not record:
        raise HTTPException(status_code=404, detail="File not found")

    output = bytearray()
    for c in record["chunks"]:
        chunk_path = os.path.join(STORAGE_DIR, f"{c['hash']}.chunk")
        if not os.path.exists(chunk_path):
            raise HTTPException(status_code=500, detail=f"Chunk missing: {c['hash'][:8]}")
        with open(chunk_path, "rb") as f:
            output.extend(decrypt_data(f.read()))

    return Response(
        content=bytes(output),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{record["filename"]}"'}
    )

@app.delete("/delete/{file_id}")
def delete_file(file_id: str, user: str = Depends(get_current_user)):
    db = load_json(DB_FILE)
    record = next((item for item in db if item["id"] == file_id and item["owner"] == user), None)
    if not record:
        raise HTTPException(status_code=404, detail="File not found")

    db = [item for item in db if item["id"] != file_id]
    save_json(DB_FILE, db)

    used_hashes = {c["hash"] for item in db for c in item["chunks"]}
    for c in record["chunks"]:
        if c["hash"] not in used_hashes:
            chunk_path = os.path.join(STORAGE_DIR, f"{c['hash']}.chunk")
            if os.path.exists(chunk_path):
                os.remove(chunk_path)

    return {"message": "File deleted and unused chunks cleaned up."}

@app.post("/cleanup")
def auto_cleanup(user: str = Depends(get_current_user)):
    db = load_json(DB_FILE)
    used_hashes = {c["hash"] for item in db for c in item["chunks"]}
    removed = 0
    for fname in os.listdir(STORAGE_DIR):
        if fname.endswith(".chunk"):
            h = fname.replace(".chunk", "")
            if h not in used_hashes:
                os.remove(os.path.join(STORAGE_DIR, fname))
                removed += 1
    return {"message": f"Auto-cleanup complete! {removed} unused duplicate/orphan chunks deleted."}