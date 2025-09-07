# app/ollama_client.py
import os
import requests
from typing import List, Dict

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
# Ollama chat endpoint (adjust if your Ollama version uses a different path)
OLLAMA_CHAT = f"{OLLAMA_URL}/api/chat"

def call_ollama(model: str, messages: List[Dict], timeout: int = 30) -> Dict:
    """
    Calls Ollama chat endpoint.
    messages: [{"role":"user","content":"..."} , {"role":"system","content":"..."}]
    Returns raw JSON response.
    """
    payload = {"model": model, "messages": messages, "stream": False}
    resp = requests.post(OLLAMA_CHAT, json=payload, timeout=timeout)
    resp.raise_for_status()
    return resp.json()

def extract_assistant_text(response_json: Dict) -> str:
    """
    Normalizes a few possible resp shapes returned by Ollama.
    """
    # Example shapes vary; adapt if yours differs
    if "response" in response_json:
        return response_json["response"]
    # fallback for choice/message
    choices = response_json.get("choices")
    if choices and isinstance(choices, list):
        msg = choices[0].get("message", {})
        return msg.get("content", "") or ""
    return str(response_json)
