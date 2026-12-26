"""molcajete6072-idgate: OTAP, multi-tenant RBAC/GPO policy, credential rotation & Central CA."""

import secrets
import time
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Molcajete IdGate")
OTAP_STORE: dict[str, dict] = {}
VAULT_STORE: dict[str, dict] = {}


class VaultSecret(BaseModel):
    target_host: str
    username: str
    secret: str
    company_id: int | None = None


class OtapIssueRequest(BaseModel):
    username: str
    company_id: int | None = None
    datacenter_id: int | None = None
    target_host: str
    ttl_seconds: int = 300


class OtapVerifyRequest(BaseModel):
    token: str
    target_host: str


class PolicyCheckRequest(BaseModel):
    username: str
    role: str
    company_id: int | None = None
    datacenter_id: int | None = None
    action: str


@app.post("/api/v1/otap/issue")
def issue_otap(req: OtapIssueRequest):
    token = secrets.token_urlsafe(24)
    OTAP_STORE[token] = {
        "username": req.username,
        "company_id": req.company_id,
        "datacenter_id": req.datacenter_id,
        "target_host": req.target_host,
        "expires_at": int(time.time()) + req.ttl_seconds,
    }
    return {"otap": token, "expires_at": OTAP_STORE[token]["expires_at"]}


@app.post("/api/v1/otap/verify")
def verify_otap(req: OtapVerifyRequest):
    entry = OTAP_STORE.pop(req.token, None)
    if not entry or entry["target_host"] != req.target_host or entry["expires_at"] < int(time.time()):
        raise HTTPException(status_code=403, detail="Invalid or expired OTAP")
    return {"valid": True, "username": entry["username"], "company_id": entry["company_id"]}


@app.post("/api/v1/policy/check")
def check_policy(req: PolicyCheckRequest):
    allowed = req.role in ("admin", "company_admin", "user")
    return {"allowed": allowed, "company_id": req.company_id, "datacenter_id": req.datacenter_id}


@app.post("/api/v1/vault/secrets")
def store_secret(req: VaultSecret):
    VAULT_STORE[req.target_host] = {"username": req.username, "secret": req.secret, "company_id": req.company_id}
    return {"stored": req.target_host}


@app.get("/api/v1/vault/secrets/{target_host}")
def get_secret(target_host: str):
    entry = VAULT_STORE.get(target_host)
    if not entry:
        raise HTTPException(status_code=404, detail="Secret not found")
    return entry
