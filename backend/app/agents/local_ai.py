import ipaddress
import json
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv
from pydantic import BaseModel, Field, ValidationError

load_dotenv()

logger = logging.getLogger("kaaval.local_ai")

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen3.5:4b"
MAX_TEXT_CHARS = 8000


class ExternalLLMBlockedError(RuntimeError):
    """Raised when OLLAMA_BASE_URL points to a non-local/external endpoint."""


class LLMExtractionSchema(BaseModel):
    urls: List[str] = Field(default_factory=list)
    upi_ids: List[str] = Field(default_factory=list)
    phones: List[str] = Field(default_factory=list)
    social_handles: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    bank_accounts: List[str] = Field(default_factory=list)


class LLMClassificationSchema(BaseModel):
    website_type: str
    fraud_type: str
    confidence: float = Field(ge=0.0, le=1.0, default=0.75)
    uncertainty_reason: str = ""


class LLMComplaintAssessmentSchema(BaseModel):
    money_sent_or_lost: bool = False
    amount_or_transfer_quote: str = ""
    threat_coercion_or_deception: bool = False
    context_quote: str = ""
    benign_routine_transaction_or_advisory: bool = False
    suggested_fraud_category: str = "Suspicious website - category undetermined"
    confidence: float = Field(ge=0.0, le=1.0, default=0.55)
    summary: str = ""


def is_local_ollama_endpoint(base_url: Optional[str] = None) -> bool:
    """
    Verify that Ollama URL points strictly to a local host so sensitive complaint
    narratives are never transmitted to external cloud LLM services.
    """
    raw = (base_url or os.getenv("OLLAMA_BASE_URL") or DEFAULT_OLLAMA_URL).strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1", "ollama", "host.docker.internal"):
        return True
    if os.getenv("OLLAMA_ALLOW_LAN", "").strip().lower() in ("1", "true", "yes"):
        try:
            ip_obj = ipaddress.ip_address(host)
            return ip_obj.is_loopback or ip_obj.is_private
        except ValueError:
            return host.endswith(".local") or host.endswith(".internal")
    return False


def sanitize_ai_input(text: Optional[str], max_len: int = MAX_TEXT_CHARS) -> str:
    if not text or not isinstance(text, str):
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    return cleaned.strip()[:max_len]


def _post_ollama_chat_with_retry(
    messages: List[Dict[str, str]],
    json_schema: Dict[str, Any],
    base_url: Optional[str] = None,
    model: Optional[str] = None,
    timeout_seconds: float = 20.0,
    max_retries: int = 2,
) -> Dict[str, Any]:
    target_url = (base_url or os.getenv("OLLAMA_BASE_URL") or DEFAULT_OLLAMA_URL).strip().rstrip("/")
    target_model = (model or os.getenv("OLLAMA_MODEL") or DEFAULT_OLLAMA_MODEL).strip()

    if not is_local_ollama_endpoint(target_url):
        raise ExternalLLMBlockedError(
            f"Blocked non-local LLM endpoint '{target_url}'. Sensitive complaint data must stay local."
        )

    payload = {
        "model": target_model,
        "messages": messages,
        "stream": False,
        "think": False,
        "format": json_schema,
        "options": {"temperature": 0},
    }

    last_exc: Optional[Exception] = None
    attempts = max(1, int(os.getenv("OLLAMA_MAX_RETRIES", str(max_retries))))
    for attempt in range(1, attempts + 1):
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.post(f"{target_url}/api/chat", json=payload)
                resp.raise_for_status()
                body = resp.json()
                content = (body.get("message") or {}).get("content")
                if not content:
                    raise ValueError("Empty message.content returned by local Ollama")
                return json.loads(content)
        except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPStatusError, ValueError, json.JSONDecodeError) as exc:
            last_exc = exc
            logger.warning("Local Ollama attempt %d/%d failed: %s", attempt, attempts, exc)
            if attempt < attempts:
                time.sleep(min(1.5, 0.25 * attempt))
    raise RuntimeError(f"Local Ollama unavailable after {attempts} attempt(s): {last_exc}")


def filter_grounded_indicators(
    source_text: str,
    extracted: Dict[str, List[str]],
) -> Tuple[Dict[str, List[str]], int]:
    """
    Prevent AI from inventing indicators: every LLM-extracted value must be grounded
    in the source complaint text (after deobfuscation / digit normalization).
    """
    low_src = (source_text or "").lower()
    digits_src = re.sub(r"\D", "", source_text or "")
    filtered: Dict[str, List[str]] = {k: [] for k in LLMExtractionSchema.model_fields}
    hallucinations_dropped = 0

    for key in filtered:
        for item in extracted.get(key, []):
            val = str(item or "").strip()
            if not val:
                continue
            val_low = val.lower()
            grounded = False
            if key in ("phones", "bank_accounts"):
                val_digits = re.sub(r"\D", "", val)
                if len(val_digits) >= 10 and (val_digits[-10:] in digits_src or val_digits in digits_src):
                    grounded = True
            elif key == "urls":
                host_part = (urlparse(val_low if "://" in val_low else f"https://{val_low}").hostname or "").removeprefix("www.")
                if val_low in low_src or (host_part and host_part in low_src):
                    grounded = True
            elif key == "social_handles":
                bare = val_low.lstrip("@")
                if f"@{bare}" in low_src or bare in low_src:
                    grounded = True
            else:
                if val_low in low_src:
                    grounded = True

            if grounded:
                if val not in filtered[key]:
                    filtered[key].append(val)
            else:
                hallucinations_dropped += 1
                logger.warning("Dropped ungrounded LLM indicator (%s=%r)", key, val)

    return filtered, hallucinations_dropped


def extract_with_local_ollama(text: str) -> Dict[str, Any]:
    """Extract grounded indicators via local Ollama with schema validation, retries, and fallback."""
    clean = sanitize_ai_input(text)
    empty = LLMExtractionSchema().model_dump()
    if not clean:
        return {
            "data": empty,
            "ai_used": False,
            "ai_fallback_used": True,
            "hallucinations_filtered": 0,
            "error": None,
        }

    prompt = (
        "You are a Tamil Nadu Police Cyber Crime Wing indicator extraction agent. "
        "The complaint may be in English, Tamil (தமிழ்), or Tanglish (Tamil written in Latin script). "
        "Extract ONLY indicators explicitly written in the complaint text "
        "(urls, upi_ids, phones, social_handles, emails, bank_accounts). "
        "Never invent, guess, or complete missing digits/characters. Return strict JSON matching the schema.\n\n"
        f"Complaint text:\n{clean}"
    )

    try:
        raw_obj = _post_ollama_chat_with_retry(
            messages=[{"role": "user", "content": prompt}],
            json_schema=LLMExtractionSchema.model_json_schema(),
            timeout_seconds=float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "25.0")),
        )
        parsed = LLMExtractionSchema.model_validate(raw_obj).model_dump()
        grounded, dropped = filter_grounded_indicators(clean, parsed)
        return {
            "data": grounded,
            "ai_used": True,
            "ai_fallback_used": False,
            "hallucinations_filtered": dropped,
            "error": None,
        }
    except (ExternalLLMBlockedError, ValidationError, Exception) as exc:
        logger.info("Local AI extraction fallback triggered: %s", exc)
        return {
            "data": empty,
            "ai_used": False,
            "ai_fallback_used": True,
            "hallucinations_filtered": 0,
            "error": str(exc),
        }


def classify_with_local_ollama(
    domain: str,
    narrative: str,
    page_title: str,
    visible_text: str,
    valid_categories: List[str],
) -> Dict[str, Any]:
    """
    Classify target domain using local Ollama with strict category validation,
    retry handling, confidence clamping, and uncertainty reporting.
    """
    clean_domain = sanitize_ai_input(domain, 255)
    clean_narr = sanitize_ai_input(narrative, 1000)
    clean_title = sanitize_ai_input(page_title, 250)
    clean_page = sanitize_ai_input(visible_text, 800)

    fallback = {
        "website_type": "Suspicious website - category undetermined",
        "fraud_type": "Suspicious website - category undetermined",
        "confidence": 0.55,
        "uncertainty": "high",
        "uncertainty_reason": "Local AI model unavailable or output unverified; deterministic fallback applied.",
        "ai_used": False,
        "ai_fallback_used": True,
    }

    prompt = (
        "You are a Tamil Nadu Police Cyber Crime classifier. Classify the TARGET DOMAIN/WEBSITE itself "
        "(NOT merely the victim's narrative story; narratives may be in English, Tamil, or Tanglish) "
        "into EXACTLY ONE category from this list:\n"
        f"{json.dumps(valid_categories)}\n\n"
        "Rules:\n"
        "1. Never invent facts not present in the evidence below.\n"
        "2. If evidence is ambiguous or insufficient, choose 'Suspicious website - category undetermined' "
        "with lower confidence and state the uncertainty_reason.\n"
        "3. If the domain is a genuine official bank/government portal merely mentioned in a complaint, "
        "classify it as 'Benign/legitimate website'.\n\n"
        f"Target Domain: {clean_domain}\nPage Title: {clean_title}\n"
        f"Complaint Narrative Context: {clean_narr}\nPage Text: {clean_page}\n\n"
        'Return strict JSON: {"website_type": "...", "fraud_type": "...", "confidence": 0.78, "uncertainty_reason": "..."}'
    )

    try:
        schema = LLMClassificationSchema.model_json_schema()
        if valid_categories:
            props = schema.get("properties") or {}
            if "website_type" in props:
                props["website_type"]["enum"] = list(valid_categories)
            if "fraud_type" in props:
                props["fraud_type"]["enum"] = list(valid_categories)
        raw_obj = _post_ollama_chat_with_retry(
            messages=[{"role": "user", "content": prompt}],
            json_schema=schema,
            timeout_seconds=float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "20.0")),
        )
        parsed = LLMClassificationSchema.model_validate(raw_obj)
        if parsed.website_type not in valid_categories or parsed.fraud_type not in valid_categories:
            logger.warning("Local AI returned out-of-taxonomy category: %s / %s", parsed.website_type, parsed.fraud_type)
            return fallback

        conf = min(0.95, max(0.50, float(parsed.confidence)))
        uncertainty = "low" if conf >= 0.85 else ("medium" if conf >= 0.70 else "high")
        return {
            "website_type": parsed.website_type,
            "fraud_type": parsed.fraud_type,
            "confidence": round(conf, 3),
            "uncertainty": uncertainty,
            "uncertainty_reason": parsed.uncertainty_reason or (
                "Insufficient evidence for high-confidence classification." if uncertainty == "high" else ""
            ),
            "ai_used": True,
            "ai_fallback_used": False,
        }
    except Exception as exc:
        logger.info("Local AI classification fallback triggered: %s", exc)
        return fallback


def _is_quote_grounded(source_text: str, quote: str) -> bool:
    """Verify an LLM evidence quote is genuinely present in source_text (normalized whitespace/case)."""
    q_norm = re.sub(r"\s+", " ", (quote or "").strip().lower())
    if len(q_norm) < 3:
        return False
    src_norm = re.sub(r"\s+", " ", (source_text or "").strip().lower())
    if q_norm in src_norm:
        return True
    # Fallback: check that >=2 significant tokens from the quote appear verbatim in source_text
    tokens = [t for t in re.findall(r"[a-z0-9\u0b80-\u0bff]{3,}", q_norm)]
    if len(tokens) >= 2:
        matched = sum(1 for t in tokens if t in src_norm)
        return matched >= max(2, (len(tokens) + 1) // 2)
    return False


def assess_complaint_semantics_with_ollama(
    narrative: str,
    valid_categories: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Use local Ollama to semantically assess multilingual (English/Tamil/Tanglish) complaints for:
    - money transferred or lost under payment/debit
    - threat, coercion, impersonation, or deceptive pretext (e.g., digital arrest, matrimony gift)
    - routine benign transactions or public advisories (which must NOT be flagged as fraud)
    All boolean assertions require grounded verbatim quotes from the complaint narrative.
    """
    clean_narr = sanitize_ai_input(narrative, 1500)
    fallback: Dict[str, Any] = {
        "ai_used": False,
        "ai_fallback_used": True,
        "money_sent_or_lost": False,
        "threat_coercion_or_deception": False,
        "benign_routine": False,
        "amount_or_transfer_quote": "",
        "context_quote": "",
        "suggested_fraud_category": None,
        "confidence": 0.0,
        "summary": "",
    }
    if not clean_narr:
        return fallback

    cats = list(valid_categories or [])
    cat_block = f"Choose suggested_fraud_category from: {json.dumps(cats)}\n" if cats else ""
    prompt = (
        "You are a Tamil Nadu Police Cyber Crime Wing triage analyst evaluating a complaint written in "
        "English, Tamil, or Tanglish (Tamil in Latin script).\n"
        "Analyze ONLY what is written in the complaint:\n"
        "1. money_sent_or_lost: true ONLY if the victim transferred, paid, deposited, sent, or lost money/crypto/fee.\n"
        "2. threat_coercion_or_deception: true ONLY if money or OTP/details were solicited/sent under threat, arrest/police/customs coercion, blackmail, impersonation, matrimony/gift/parcel/task/investment deception, or scam non-delivery/blocking.\n"
        "3. benign_routine_transaction_or_advisory: true if this is a normal legitimate bill payment, utility/hospital/rent/split payment, courier delay query without fee scam, official portal status check, or public scam awareness advisory.\n"
        "4. amount_or_transfer_quote & context_quote: MUST be exact short substrings copied verbatim from the complaint text proving points 1 and 2 (leave empty string if false).\n"
        f"{cat_block}"
        "Never treat a normal bill payment, normal receipt, or awareness advisory as fraud.\n\n"
        f"Complaint text:\n{clean_narr}"
    )

    try:
        schema = LLMComplaintAssessmentSchema.model_json_schema()
        if cats:
            props = schema.get("properties") or {}
            if "suggested_fraud_category" in props:
                props["suggested_fraud_category"]["enum"] = cats
        raw_obj = _post_ollama_chat_with_retry(
            messages=[{"role": "user", "content": prompt}],
            json_schema=schema,
            timeout_seconds=float(os.getenv("OLLAMA_COMPLAINT_TIMEOUT_SECONDS", "15.0")),
            max_retries=1,
        )
        parsed = LLMComplaintAssessmentSchema.model_validate(raw_obj)
        money_ok = bool(parsed.money_sent_or_lost and _is_quote_grounded(clean_narr, parsed.amount_or_transfer_quote))
        context_ok = bool(parsed.threat_coercion_or_deception and _is_quote_grounded(clean_narr, parsed.context_quote))
        benign_flag = bool(parsed.benign_routine_transaction_or_advisory)
        if benign_flag and not (money_ok and context_ok):
            money_ok = False
            context_ok = False
        cat = parsed.suggested_fraud_category if (not cats or parsed.suggested_fraud_category in cats) else None
        return {
            "ai_used": True,
            "ai_fallback_used": False,
            "money_sent_or_lost": money_ok,
            "threat_coercion_or_deception": context_ok,
            "benign_routine": benign_flag,
            "amount_or_transfer_quote": parsed.amount_or_transfer_quote.strip() if money_ok else "",
            "context_quote": parsed.context_quote.strip() if context_ok else "",
            "suggested_fraud_category": cat,
            "confidence": round(min(0.95, max(0.0, float(parsed.confidence))), 3),
            "summary": (parsed.summary or "").strip()[:300],
        }
    except Exception as exc:
        logger.info("Local AI complaint semantic assessment fallback triggered: %s", exc)
        return fallback
