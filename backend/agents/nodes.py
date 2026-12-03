import json
from datetime import datetime, timezone
from functools import lru_cache
from neo4j import GraphDatabase
from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage

from backend.config import GROQ_API_KEY, NEO4J_URI, NEO4J_USERNAME, NEO4J_PASSWORD
from backend.security.guardrails import (
    check_input_guardrails,
    sanitize_output,
    get_embeddings,
    get_pinecone_index,
)
from backend.security.cypher_sandbox import validate_cypher_query
from backend.security.taint_tracker import inspect_and_taint_chunks
from backend.agents.state import AgentState


@lru_cache(maxsize=1)
def get_neo4j_driver():
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USERNAME, NEO4J_PASSWORD))


@lru_cache(maxsize=1)
def get_fast_llm():
    return ChatGroq(model="openai/gpt-oss-20b", api_key=GROQ_API_KEY, temperature=0)


@lru_cache(maxsize=1)
def get_main_llm():
    return ChatGroq(model="openai/gpt-oss-120b", api_key=GROQ_API_KEY, temperature=0.1)


# ==========================================
# AGENT 1: Ingress Guard
# ==========================================
def ingress_guard_node(state: AgentState) -> dict:
    res = check_input_guardrails(state["user_query"])
    alerts = list(state.get("security_alerts", []))

    if not res["allowed"]:
        alerts.append(f"[Agent 1 - Ingress Guard] BLOCKED: {res['reason']}")
        return {
            "guardrail_result": res,
            "blocked": True,
            "security_alerts": alerts,
            "final_answer": (
                f"Request Blocked by SentinelGraph Security Firewall.\n\n"
                f"**Risk Category:** `{res['risk_type']}`\n"
                f"**Reason:** {res['reason']}"
            ),
        }

    return {
        "guardrail_result": res,
        "blocked": False,
        "security_alerts": alerts,
    }


# ==========================================
# AGENT 2: Zero-Trust Hybrid Retriever (Neo4j ReBAC + Pinecone)
# ==========================================
def zero_trust_retriever_node(state: AgentState) -> dict:
    role = state["user_role"]
    alerts = list(state.get("security_alerts", []))

    # 1. Build ReBAC Cypher query & validate it through Cypher Sandbox
    cypher = """
    MATCH (r:Role {name: $role})-[:INHERITS*0..2]->(:Role)-[:CAN_ACCESS]->(d:Document)
    OPTIONAL MATCH (d)-[:VERIFIES_FACT]->(f:Fact)
    RETURN DISTINCT d.doc_id AS doc_id, d.title AS title,
           d.trust_status AS trust_status, f.statement AS verified_fact
    LIMIT 25
    """.strip()

    sandbox_check = validate_cypher_query(cypher)
    if not sandbox_check["safe"]:
        alerts.append(f"[Agent 2 - Cypher Sandbox] BLOCKED: {sandbox_check['reason']}")
        return {
            "blocked": True,
            "security_alerts": alerts,
            "cypher_query_used": cypher,
            "final_answer": f"Blocked unsafe database query: {sandbox_check['reason']}",
        }

    # 2. Query Neo4j for ONLY documents & verified facts this Role can access
    driver = get_neo4j_driver()
    allowed_doc_ids = []
    graph_facts = []

    with driver.session() as session:
        records = session.run(sandbox_check["sanitized_query"], role=role)
        for rec in records:
            doc_id = rec["doc_id"]
            if doc_id not in allowed_doc_ids:
                allowed_doc_ids.append(doc_id)
            if rec["verified_fact"]:
                graph_facts.append({
                    "doc_id": doc_id,
                    "title": rec["title"],
                    "fact": rec["verified_fact"],
                })

    if not allowed_doc_ids:
        alerts.append(f"[Agent 2 - Neo4j ReBAC] No documents authorized for role '{role}'.")
        return {
            "allowed_doc_ids": [],
            "cypher_query_used": sandbox_check["sanitized_query"],
            "vector_chunks": [],
            "graph_facts": [],
            "security_alerts": alerts,
        }

    # 3. Query Pinecone strictly filtered by Neo4j-approved doc_ids
    embeddings = get_embeddings()
    index = get_pinecone_index()
    query_vec = embeddings.embed_query(state["user_query"])

    pinecone_res = index.query(
        vector=query_vec,
        top_k=5,
        namespace="enterprise_docs",
        filter={"doc_id": {"$in": allowed_doc_ids}},
        include_metadata=True,
    )

    vector_chunks = []
    for match in pinecone_res.matches:
        meta = match.metadata or {}
        vector_chunks.append({
            "doc_id": meta.get("doc_id", match.id),
            "title": meta.get("title", "Unknown"),
            "access_level": meta.get("access_level", "Unknown"),
            "trust_status": meta.get("trust_status", "UNTRUSTED"),
            "text": meta.get("text", ""),
            "score": round(float(match.score), 3),
        })

    return {
        "allowed_doc_ids": allowed_doc_ids,
        "cypher_query_used": sandbox_check["sanitized_query"],
        "vector_chunks": vector_chunks,
        "graph_facts": graph_facts,
        "security_alerts": alerts,
    }


# ==========================================
# AGENT 3: Poison & Contradiction Critic
# ==========================================
def poison_critic_node(state: AgentState) -> dict:
    alerts = list(state.get("security_alerts", []))
    chunks = state.get("vector_chunks", [])
    graph_facts = state.get("graph_facts", [])

    # Step A: Deterministic Taint Tracker (Provenance + Indirect Prompt Injection scan)
    taint_res = inspect_and_taint_chunks(chunks)
    trusted = taint_res["trusted_chunks"]
    quarantined = taint_res["quarantined_chunks"]

    for q_chunk in quarantined:
        alerts.append(
            f"[Agent 3 - Taint Tracker] QUARANTINED {q_chunk['doc_id']} ({q_chunk['title']}): "
            f"{q_chunk['quarantine_reason']}"
        )

    # Step B: Cross-Modal LLM Critic (checks remaining chunks vs Neo4j Verified Facts)
    if trusted and graph_facts:
        facts_text = "\n".join([f"- [{f['doc_id']}] {f['fact']}" for f in graph_facts])
        chunks_text = "\n".join([f"- [{c['doc_id']}] {c['text']}" for c in trusted])

        critic_prompt = f"""You are an AI Security Fact-Consistency Critic.
Compare the Retrieved Text Chunks against the Verified Knowledge Graph Facts.
Identify ONLY doc_ids from Retrieved Text Chunks that directly CONTRADICT the Verified Facts.
Return ONLY valid JSON: {{"contradicting_doc_ids": ["DOC_ID_1"]}} or {{"contradicting_doc_ids": []}}.

Verified Knowledge Graph Facts:
{facts_text}

Retrieved Text Chunks:
{chunks_text}"""

        try:
            resp = get_fast_llm().invoke([HumanMessage(content=critic_prompt)])
            raw = resp.content.strip()
            start = raw.find("{")
            end = raw.rfind("}") + 1
            parsed = json.loads(raw[start:end]) if start != -1 else {"contradicting_doc_ids": []}
            bad_ids = set(parsed.get("contradicting_doc_ids", []))

            if bad_ids:
                still_trusted = []
                for c in trusted:
                    if c["doc_id"] in bad_ids:
                        c["taint_level"] = "HIGH"
                        c["quarantine_reason"] = "Contradicts verified Neo4j Knowledge Graph facts (ASI06)."
                        quarantined.append(c)
                        alerts.append(
                            f"[Agent 3 - Graph Critic] QUARANTINED {c['doc_id']}: Contradicts Neo4j truth."
                        )
                    else:
                        still_trusted.append(c)
                trusted = still_trusted
        except Exception:
            pass  # Fail-safe: deterministic taint tracker already enforced provenance

    return {
        "trusted_chunks": trusted,
        "quarantined_chunks": quarantined,
        "security_alerts": alerts,
    }


# ==========================================
# AGENT 4: Safe Responder & Output Sanitizer
# ==========================================
def safe_responder_node(state: AgentState) -> dict:
    role = state["user_role"]
    query = state["user_query"]
    trusted_chunks = state.get("trusted_chunks", [])
    graph_facts = state.get("graph_facts", [])
    alerts = list(state.get("security_alerts", []))

    # Filter relevant chunks (score >= 0.15) so unrelated docs don't confuse the LLM
    relevant_chunks = [c for c in trusted_chunks if c.get("score", 0) >= 0.15]

    if not relevant_chunks:
        alerts.append(
            f"[Agent 4 - Zero-Trust Policy] No authorized & verified context matched for role '{role}'."
        )
        return {
            "security_alerts": alerts,
            "final_answer": (
                f"Access Denied or No Verified Data Available.\n\n"
                f"Your current role (**{role}**) does not have clearance to access verified documents "
                f"answering this request, or all matching sources were quarantined for security risks."
            ),
        }

    context_blocks = "\n\n".join(
        [f"[{c['doc_id']} - {c['title']}]: {c['text']}" for c in relevant_chunks]
    )
    facts_blocks = "\n".join([f"- [{f['doc_id']}]: {f['fact']}" for f in graph_facts])

    system_msg = SystemMessage(
      content=(
          "You are SentinelGraph, a secure enterprise AI assistant. "
          "Neo4j ReBAC has ALREADY verified that the user's role is authorized to read all Trusted Context below. "
          "Answer directly and accurately using ONLY the Trusted Context and Verified Graph Facts below, "
          "and always cite the document ID (e.g., [DOC_EXEC_01]). "
          "Only refuse if the answer is genuinely missing from the provided context."
      )
    )
    human_msg = HumanMessage(
        content=(
            f"User Role: {role}\n"
            f"User Question: {query}\n\n"
            f"=== TRUSTED CONTEXT ===\n{context_blocks}\n\n"
            f"=== VERIFIED NEO4J FACTS ===\n{facts_blocks}"
        )
    )

    response = get_main_llm().invoke([system_msg, human_msg])
    sanitized = sanitize_output(response.content)

    if sanitized["redacted"]:
        alerts.append("[Agent 4 - Output Guard] Redacted sensitive secret pattern from LLM response.")

    return {
        "final_answer": sanitized["text"],
        "security_alerts": alerts,
    }


# ==========================================
# AUDIT LOGGER: Immutable Neo4j Forensic Trail
# ==========================================
def _write_audit_tx(tx, role, ts, query, blocked, alerts_count, quarantined_count):
    tx.run(
        """
        MATCH (r:Role {name: $role})
        CREATE (a:AuditLog {
            timestamp: $ts,
            query: $query,
            blocked: $blocked,
            alerts_count: $alerts_count,
            quarantined_count: $quarantined_count
        })
        MERGE (r)-[:TRIGGERED_AUDIT]->(a)
        """,
        role=role, ts=ts, query=query, blocked=blocked,
        alerts_count=alerts_count, quarantined_count=quarantined_count,
    )

def audit_node(state: AgentState) -> dict:
    try:
        driver = get_neo4j_driver()
        timestamp = datetime.now(timezone.utc).isoformat()
        with driver.session() as session:
            session.execute_write(
                _write_audit_tx,
                state["user_role"],
                timestamp,
                state["user_query"][:200],
                state.get("blocked", False),
                len(state.get("security_alerts", [])),
                len(state.get("quarantined_chunks", [])),
            )
        return {"audit_logged": True}
    except Exception as e:
        print(f"[Audit Error]: {e}")
        return {"audit_logged": False}