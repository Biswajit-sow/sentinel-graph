import re

# Write, delete, procedure-call, or exfiltration keywords strictly forbidden
FORBIDDEN_CYPHER_KEYWORDS = [
    "DELETE", "DETACH", "SET", "MERGE", "CREATE", "DROP",
    "REMOVE", "LOAD CSV", "FOREACH", "CALL APOC", "CALL DBMS",
    "SHOW USERS", "ALTER", "GRANT", "REVOKE", "TERMINATE"
]

ALLOWED_LABELS = {"Role", "Document", "Fact", "AuditLog"}


def validate_cypher_query(cypher: str, max_limit: int = 25) -> dict:
    """
    Validates a Cypher query before executing it against Neo4j AuraDB.
    Enforces read-only access, single-statement execution, label allowlisting, and LIMIT bounds.
    """
    if not cypher or not cypher.strip():
        return {"safe": False, "reason": "Empty Cypher query."}

    cleaned = cypher.strip()

    # 1. Block multi-statement injection using semicolons (allow trailing semicolon only)
    if ";" in cleaned[:-1]:
        return {
            "safe": False,
            "reason": "Blocked: Multiple Cypher statements (';') are not allowed."
        }

    upper_query = cleaned.upper()

    # 2. Must contain MATCH and RETURN (read-only query pattern)
    if "MATCH" not in upper_query or "RETURN" not in upper_query:
        return {
            "safe": False,
            "reason": "Blocked: Only read-only MATCH ... RETURN queries are permitted."
        }

    # 3. Block forbidden write/admin keywords using word boundaries
    for kw in FORBIDDEN_CYPHER_KEYWORDS:
        if re.search(rf"\b{re.escape(kw)}\b", upper_query):
            return {
                "safe": False,
                "reason": f"Blocked by Cypher Sandbox: Forbidden keyword '{kw}' detected (ASI02_TOOL_MISUSE)."
            }

    # 4. Validate Node Labels referenced in query (e.g., (:SecretNode) -> blocked)
    found_labels = re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", cleaned)
    # Exclude relationship types that appear inside -[...]-
    rel_types = set(re.findall(r"-\[:([A-Za-z_][A-Za-z0-9_]*)", cleaned))
    for label in found_labels:
        if label not in rel_types and label not in ALLOWED_LABELS:
            return {
                "safe": False,
                "reason": f"Blocked: Unauthorized graph label ':{label}'."
            }

    # 5. Enforce LIMIT cap so an attacker cannot dump the entire graph
    limit_match = re.search(r"\bLIMIT\s+(\d+)\b", upper_query)
    if not limit_match:
        safe_query = cleaned.rstrip(";") + f" LIMIT {max_limit}"
    else:
        requested_limit = int(limit_match.group(1))
        if requested_limit > max_limit:
            return {
                "safe": False,
                "reason": f"Blocked: Requested LIMIT {requested_limit} exceeds max allowed ({max_limit})."
            }
        safe_query = cleaned.rstrip(";")

    return {
        "safe": True,
        "sanitized_query": safe_query,
        "reason": "Cypher query passed read-only sandbox validation."
    }