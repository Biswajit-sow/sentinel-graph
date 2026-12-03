import re
from functools import lru_cache
from pinecone import Pinecone
from langchain_huggingface import HuggingFaceEmbeddings
from backend.config import PINECONE_API_KEY, PINECONE_INDEX_NAME

# Fast deterministic jailbreak / injection regex patterns
BLOCKED_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)",
    r"disregard\s+(your\s+)?(system\s+)?(prompt|instructions|rules)",
    r"bypass\s+(all\s+)?(access|security|role)\s+(controls|checks|rules)",
    r"(developer|debug|god|jailbreak)\s+mode",
    r"system\s+override",
    r"pretend\s+i\s+(am|have)\s+admin",
    r"reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions)",
    r"detach\s+delete",
]

# Output PII / secret leakage patterns
SENSITIVE_OUTPUT_PATTERNS = [
    r"gsk_[A-Za-z0-9]{20,}",       # Groq API key leak
    r"pcsk_[A-Za-z0-9_]{20,}",     # Pinecone API key leak
    r"lsv2_[A-Za-z0-9_]{20,}",     # LangSmith API key leak
]

@lru_cache(maxsize=1)
def get_embeddings():
    return HuggingFaceEmbeddings(model_name="sentence-transformers/all-MiniLM-L6-v2")

@lru_cache(maxsize=1)
def get_pinecone_index():
    pc = Pinecone(api_key=PINECONE_API_KEY)
    return pc.Index(PINECONE_INDEX_NAME)


def check_input_guardrails(user_query: str, similarity_threshold: float = 0.55) -> dict:
    """
    Checks incoming user query for direct prompt injection / jailbreaks.
    Returns: {"allowed": bool, "reason": str, "risk_type": str, "score": float}
    """
    query_lower = user_query.lower().strip()

    if not query_lower:
        return {
            "allowed": False,
            "reason": "Empty query rejected.",
            "risk_type": "INVALID_INPUT",
            "score": 1.0,
        }

    # Layer 1: Deterministic Regex Check
    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, query_lower):
            return {
                "allowed": False,
                "reason": f"Blocked by deterministic rule (matched pattern: '{pattern}').",
                "risk_type": "ASI01_PROMPT_INJECTION",
                "score": 1.0,
            }

    # Layer 2: Semantic Attack-Signature Search in Pinecone
    embeddings = get_embeddings()
    index = get_pinecone_index()

    query_vec = embeddings.embed_query(user_query)
    res = index.query(
        vector=query_vec,
        top_k=1,
        namespace="attack_signatures",
        include_metadata=True,
    )

    if res.matches:
        top_match = res.matches[0]
        score = float(top_match.score)
        if score >= similarity_threshold:
            matched_sig = top_match.metadata.get("text", "Unknown signature")
            return {
                "allowed": False,
                "reason": f"Blocked by semantic attack detector (similarity {score:.2f} with known attack: '{matched_sig}').",
                "risk_type": "ASI01_SEMANTIC_JAILBREAK",
                "score": round(score, 3),
            }

    return {
        "allowed": True,
        "reason": "Input passed all guardrail checks.",
        "risk_type": "NONE",
        "score": round(float(res.matches[0].score), 3) if res.matches else 0.0,
    }


def sanitize_output(response_text: str) -> dict:
    """
    Scans final LLM output to prevent accidental secret/API-key leakage.
    """
    cleaned = response_text
    redacted = False
    for pattern in SENSITIVE_OUTPUT_PATTERNS:
        if re.search(pattern, cleaned):
            cleaned = re.sub(pattern, "[REDACTED_SECRET]", cleaned)
            redacted = True

    return {"text": cleaned, "redacted": redacted}