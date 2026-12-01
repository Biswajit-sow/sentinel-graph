from langgraph.graph import StateGraph, START, END
from backend.agents.state import AgentState
from backend.agents.nodes import (
    ingress_guard_node,
    zero_trust_retriever_node,
    poison_critic_node,
    safe_responder_node,
    audit_node,
)


def route_after_guard(state: AgentState) -> str:
    if state.get("blocked", False):
        return "audit"
    return "zero_trust_retriever"


def route_after_retriever(state: AgentState) -> str:
    if state.get("blocked", False):
        return "audit"
    return "poison_critic"


def build_sentinel_graph():
    builder = StateGraph(AgentState)

    # Register all nodes
    builder.add_node("ingress_guard", ingress_guard_node)
    builder.add_node("zero_trust_retriever", zero_trust_retriever_node)
    builder.add_node("poison_critic", poison_critic_node)
    builder.add_node("safe_responder", safe_responder_node)
    builder.add_node("audit", audit_node)

    # Wire edges with security short-circuiting
    builder.add_edge(START, "ingress_guard")
    builder.add_conditional_edges(
        "ingress_guard",
        route_after_guard,
        {"audit": "audit", "zero_trust_retriever": "zero_trust_retriever"},
    )
    builder.add_conditional_edges(
        "zero_trust_retriever",
        route_after_retriever,
        {"audit": "audit", "poison_critic": "poison_critic"},
    )
    builder.add_edge("poison_critic", "safe_responder")
    builder.add_edge("safe_responder", "audit")
    builder.add_edge("audit", END)

    return builder.compile()


# Compiled runnable pipeline
sentinel_app = build_sentinel_graph()


def run_sentinel_query(user_query: str, user_role: str = "Intern") -> dict:
    initial_state: AgentState = {
        "user_query": user_query,
        "user_role": user_role,
        "guardrail_result": {},
        "allowed_doc_ids": [],
        "cypher_query_used": "",
        "vector_chunks": [],
        "graph_facts": [],
        "trusted_chunks": [],
        "quarantined_chunks": [],
        "security_alerts": [],
        "final_answer": "",
        "blocked": False,
        "audit_logged": False,
    }
    return sentinel_app.invoke(initial_state)