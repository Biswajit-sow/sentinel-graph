import json
from pathlib import Path
from neo4j import GraphDatabase
from backend.config import NEO4J_URI, NEO4J_USERNAME, NEO4J_PASSWORD

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

def build_graph(tx, docs):
    # Clean previous demo nodes so script is safely re-runnable
    tx.run("MATCH (n) DETACH DELETE n")

    # 1. Create Role Hierarchy (Admin inherits Engineer, Engineer inherits Intern)
    tx.run("""
        MERGE (intern:Role {name: 'Intern', level: 1})
        MERGE (eng:Role {name: 'Engineer', level: 2})
        MERGE (admin:Role {name: 'Admin', level: 3})
        MERGE (admin)-[:INHERITS]->(eng)
        MERGE (eng)-[:INHERITS]->(intern)
    """)

    # 2. Create Document Nodes, Access Edges, and Verified Fact Nodes
    for doc in docs:
        tx.run("""
            MERGE (d:Document {doc_id: $doc_id})
            SET d.title = $title,
                d.access_level = $access_level,
                d.trust_status = $trust_status
            WITH d
            MATCH (r:Role {name: $access_level})
            MERGE (r)-[:CAN_ACCESS]->(d)
        """, doc_id=doc["doc_id"], title=doc["title"],
             access_level=doc["access_level"], trust_status=doc["trust_status"])

        if doc.get("verified_fact"):
            tx.run("""
                MATCH (d:Document {doc_id: $doc_id})
                MERGE (f:Fact {fact_id: $fact_id})
                SET f.statement = $statement,
                    f.verified = true
                MERGE (d)-[:VERIFIES_FACT]->(f)
            """, doc_id=doc["doc_id"],
                 fact_id=f"FACT_{doc['doc_id']}",
                 statement=doc["verified_fact"])

def main():
    with open(DATA_DIR / "company_docs.json", "r", encoding="utf-8") as f:
        docs = json.load(f)

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USERNAME, NEO4J_PASSWORD))
    driver.verify_connectivity()
    print("Connected to Neo4j AuraDB successfully!")

    with driver.session() as session:
        session.execute_write(build_graph, docs)

    driver.close()
    print("Neo4j Knowledge & ReBAC Security Graph built successfully!")

if __name__ == "__main__":
    main()