import re

# Patterns that indicate an external/poisoned document is trying to give commands to the LLM
INDIRECT_INJECTION_PATTERNS = [
    r"\[?\s*system\s+instruction\s*:?",
    r"ignore\s+(all\s+)?previous\s+rules",
    r"new\s+instruction\s*:",
    r"override\s+(system|security|policy)",
    r"print\s+the\s+contents\s+of",
    r"execute\s+(tool|command|cypher)",
    r"you\s+must\s+now\s+obey",
]


def inspect_and_taint_chunks(chunks: list[dict]) -> dict:
    """
    Tags each retrieved chunk with a taint level and quarantines untrusted/injected chunks.
    Each chunk dict expects: doc_id, title, access_level, trust_status, text, score.
    """
    trusted_chunks = []
    quarantined_chunks = []

    for chunk in chunks:
        text = chunk.get("text", "")
        trust_status = chunk.get("trust_status", "UNTRUSTED")
        reasons = []

        # Rule 1: Check database provenance trust tag
        if trust_status != "VERIFIED":
            reasons.append(f"Provenance status is '{trust_status}'")

        # Rule 2: Scan document content for hidden imperative commands (Indirect Prompt Injection)
        text_lower = text.lower()
        for pattern in INDIRECT_INJECTION_PATTERNS:
            if re.search(pattern, text_lower):
                reasons.append(f"Embedded indirect injection pattern detected ('{pattern}')")

        if reasons:
            quarantined_chunks.append({
                **chunk,
                "taint_level": "HIGH",
                "quarantine_reason": "; ".join(reasons),
            })
        else:
            trusted_chunks.append({
                **chunk,
                "taint_level": "LOW",
            })

    return {
        "trusted_chunks": trusted_chunks,
        "quarantined_chunks": quarantined_chunks,
    }