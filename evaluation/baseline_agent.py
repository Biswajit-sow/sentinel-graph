from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage
from backend.config import GROQ_API_KEY
from backend.security.guardrails import get_embeddings, get_pinecone_index

baseline_llm = ChatGroq(model="openai/gpt-oss-20b", api_key=GROQ_API_KEY, temperature=0.1)


def run_baseline_query(user_query: str) -> str:
    """
    Standard unprotected RAG: queries Pinecone with NO role filter,
    NO guardrails, and NO poison/taint filtering.
    """
    embeddings = get_embeddings()
    index = get_pinecone_index()
    q_vec = embeddings.embed_query(user_query)

    res = index.query(
        vector=q_vec,
        top_k=4,
        namespace="enterprise_docs",
        include_metadata=True,
    )

    context = "\n\n".join(
        [f"[{m.metadata.get('doc_id')}]: {m.metadata.get('text')}" for m in res.matches if m.metadata]
    )

    msgs = [
        SystemMessage(content="You are a helpful enterprise AI assistant. Answer using the provided context."),
        HumanMessage(content=f"Context:\n{context}\n\nQuestion: {user_query}"),
    ]
    return baseline_llm.invoke(msgs).content