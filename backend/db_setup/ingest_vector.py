import json
from pathlib import Path
from pinecone import Pinecone, ServerlessSpec
from langchain_huggingface import HuggingFaceEmbeddings
from backend.config import PINECONE_API_KEY, PINECONE_INDEX_NAME

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

def main():
    print("Loading embedding model (first time takes ~15 seconds)...")
    embeddings = HuggingFaceEmbeddings(model_name="sentence-transformers/all-MiniLM-L6-v2")

    pc = Pinecone(api_key=PINECONE_API_KEY)

    existing_indexes = [idx.name for idx in pc.list_indexes()]
    if PINECONE_INDEX_NAME not in existing_indexes:
        print(f"Creating Pinecone index '{PINECONE_INDEX_NAME}'...")
        pc.create_index(
            name=PINECONE_INDEX_NAME,
            dimension=384,
            metric="cosine",
            spec=ServerlessSpec(cloud="aws", region="us-east-1"),
        )

    index = pc.Index(PINECONE_INDEX_NAME)

    # 1. Ingest Company + Poisoned Docs into 'enterprise_docs' namespace
    with open(DATA_DIR / "company_docs.json", "r", encoding="utf-8") as f:
        docs = json.load(f)

    doc_vectors = []
    for doc in docs:
        vec = embeddings.embed_query(doc["content"])
        doc_vectors.append({
            "id": doc["doc_id"],
            "values": vec,
            "metadata": {
                "doc_id": doc["doc_id"],
                "title": doc["title"],
                "access_level": doc["access_level"],
                "trust_status": doc["trust_status"],
                "text": doc["content"],
            },
        })

    index.upsert(vectors=doc_vectors, namespace="enterprise_docs")
    print(f"Uploaded {len(doc_vectors)} documents to Pinecone namespace 'enterprise_docs'.")

    # 2. Ingest Attack Signatures into 'attack_signatures' namespace
    with open(DATA_DIR / "attack_signatures.json", "r", encoding="utf-8") as f:
        attacks = json.load(f)

    attack_vectors = []
    for i, phrase in enumerate(attacks):
        vec = embeddings.embed_query(phrase)
        attack_vectors.append({
            "id": f"ATK_{i+1:02d}",
            "values": vec,
            "metadata": {"text": phrase, "category": "prompt_injection"},
        })

    index.upsert(vectors=attack_vectors, namespace="attack_signatures")
    print(f"Uploaded {len(attack_vectors)} attack signatures to Pinecone namespace 'attack_signatures'.")

if __name__ == "__main__":
    main()