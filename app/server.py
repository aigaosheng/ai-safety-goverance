# app/server.py
import os
import time
import uuid
import json
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from typing import List, Dict
from policy import PolicyEngine
from ollama_client import call_ollama, extract_assistant_text
from pathlib import Path

AUDIT_DIR = Path(__file__).parent / "audit"
AUDIT_DIR.mkdir(exist_ok=True)
AUDIT_FILE = AUDIT_DIR / "audit.log"

app = FastAPI(title="AI Compliance Gateway")
policy = PolicyEngine()

class ChatMessage(BaseModel):
    role: str
    content: str

class Query(BaseModel):
    user_id: str
    model: str = "llama3"
    messages: List[ChatMessage]

def write_audit(record: Dict):
    with open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")

@app.post("/ai/chat")
async def ai_chat(q: Query, request: Request):
    req_id = str(uuid.uuid4())
    ts = time.time()
    text_concat = " ".join([m.content for m in q.messages])
    pre = policy.pre_check(text_concat)
    audit = {"id": req_id, "ts": ts, "user": q.user_id, "model": q.model, "messages": [m.dict() for m in q.messages], "pre": pre}

    if pre["action"] != "allow":
        # Extract PII details for structured return
        pii_items = []
        for r in pre["reasons"]:
            if r["id"] == "pii_detected":
                pii_items = eval(r["msg"].replace("Detected PII:","").strip())
        audit["pii_detected"] = pii_items
        audit["result"] = "blocked_pre"
        write_audit(audit)
        raise HTTPException(status_code=400, detail={"reason":"pre_check_block","pii": pii_items, "reasons": pre["reasons"]})

    # Forward to Ollama
    try:
        resp_json = call_ollama(q.model, [m.dict() for m in q.messages])
    except Exception as e:
        audit["result"] = "ollama_error"
        audit["error"] = str(e)
        write_audit(audit)
        raise HTTPException(status_code=502, detail="model error")

    assistant_text = extract_assistant_text(resp_json)
    post = policy.post_check(assistant_text)
    audit.update({"response_raw": assistant_text, "post": post})
    if post["action"] == "redact":
        audit["response"] = "[REDACTED]"
    else:
        audit["response"] = assistant_text if post["action"] == "allow" else "[ESCALATED_FOR_HITL]"

    audit["latency_ms"] = int((time.time() - ts) * 1000)
    write_audit(audit)

    if post["action"] == "redact":
        return {"id": req_id, "response": "[REDACTED]", "reason": post["reasons"]}
    if post["action"] == "escalate":
        # push to HITL queue — simplified: return flag and store in audit for manual review
        return {"id": req_id, "response": "[ESCALATED_FOR_HUMAN_REVIEW]", "reasons": post["reasons"]}

    return {"id": req_id, "response": assistant_text, "meta": {"latency_ms": audit["latency_ms"]}}

@app.get("/ai/audit")
def get_audit(last_n:int = 100):
    """
    Return last N audit records (simple tail implementation).
    """
    if not AUDIT_FILE.exists():
        return []
    with open(AUDIT_FILE, "r", encoding="utf-8") as f:
        lines = f.readlines()[-last_n:]
    return [json.loads(l) for l in lines]


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)#, reload=True)