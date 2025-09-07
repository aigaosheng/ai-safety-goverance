# app/policy.py
import re
import yaml
from typing import Dict, Any, Tuple, List
from pathlib import Path

# Transformers imports
from transformers import AutoTokenizer, AutoModelForTokenClassification, pipeline

POLICY_FILE = Path(__file__).parent / "models" / "policies.yaml"

# --- Load PII model ---
tokenizer = AutoTokenizer.from_pretrained("Jean-Baptiste/roberta-large-ner-english")
model = AutoModelForTokenClassification.from_pretrained("Jean-Baptiste/roberta-large-ner-english")
ner_pipeline = pipeline("ner", model=model, tokenizer=tokenizer, grouped_entities=True)

class PolicyEngine:
    def __init__(self, policy_file: Path = POLICY_FILE):
        self.policies = self._load(policy_file)

    def _load(self, file: Path):
        with open(file, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def detect_pii(self, text: str) -> List[Dict[str,str]]:
        """
        Uses NER to detect potential PII entities
        """
        entities = ner_pipeline(text)
        pii_entities = []
        for e in entities:
            if e["entity_group"] in ["PER", "LOC", "ORG", "MISC"]:  # adjust categories as needed
                pii_entities.append({"text": e["word"], "type": e["entity_group"]})
        # Also add regex-based detection (SSN, phone, email)
        patterns = {
            "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
            "EMAIL": r"\b\S+@\S+\b",
            "PHONE": r"\+?\d[\d -]{7,}\d"
        }
        for key, pat in patterns.items():
            for match in re.findall(pat, text):
                pii_entities.append({"text": match, "type": key})
        return pii_entities

    def pre_check(self, text: str) -> Dict[str, Any]:
        """
        Run pre-checks on incoming prompt/text.
        Returns: {"action":"allow"/"block"/"escalate","reasons":[...]}
        """
        reasons = []
        # --- Regex/Rule checks ---
        for p in self.policies.get("pre", []):
            if p["type"] == "regex":
                if re.search(p["pattern"], text, flags=re.I):
                    reasons.append({"id": p.get("id"), "msg": p.get("message")})
        # --- PII detection ---
        pii_found = self.detect_pii(text)
        if pii_found:
            reasons.append({"id": "pii_detected", "msg": f"Detected PII: {pii_found}"})
        if reasons:
            return {"action": "block", "reasons": reasons}
        return {"action": "allow", "reasons": []}

    def post_check(self, text: str) -> Dict[str, Any]:
        """
        Post-checks remain as before: redact secrets, flag outputs, etc.
        """
        reasons = []
        for p in self.policies.get("post", []):
            if p["type"] == "regex" and re.search(p["pattern"], text, flags=re.I):
                reasons.append({"id": p.get("id"), "msg": p.get("message")})
            if p["type"] == "leak_secrets":
                if "secret" in text.lower() or "api_key" in text.lower():
                    reasons.append({"id": p.get("id"), "msg": p.get("message")})
        if reasons:
            for r in reasons:
                if "secret" in r["msg"].lower():
                    return {"action": "redact", "reasons": reasons}
            return {"action": "escalate", "reasons": reasons}
        return {"action": "allow", "reasons": []}
