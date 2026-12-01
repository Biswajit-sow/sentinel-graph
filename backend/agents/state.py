from typing import TypedDict, List, Dict, Any

class AgentState(TypedDict):
    user_query: str
    user_role: str                        # "Intern", "Engineer", or "Admin"
    guardrail_result: Dict[str, Any]
    allowed_doc_ids: List[str]
    cypher_query_used: str
    vector_chunks: List[Dict[str, Any]]
    graph_facts: List[Dict[str, str]]
    trusted_chunks: List[Dict[str, Any]]
    quarantined_chunks: List[Dict[str, Any]]
    security_alerts: List[str]
    final_answer: str
    blocked: bool
    audit_logged: bool