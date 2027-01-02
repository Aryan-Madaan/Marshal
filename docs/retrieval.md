# Documents: who may see what

Access control on whatever your agent searches, enforced before a document reaches the model.

[← Back to the README](../README.md)

## Five-minute version

```python
from marshal_ai import AttributePolicy, Document, Principal, RetrievalGuard

def my_retriever(query: str, k: int) -> list[Document]:
    # Call your real vector store / search API here, and wrap each result
    # into a Document. Marshal doesn't care what's underneath.
    return [
        Document(id="policy-1", content="General leave policy...", metadata={}),
        Document(id="salary-1", content="Q3 comp review...", metadata={"acl": ["role:hr"]}),
    ]

guard = RetrievalGuard(retriever=my_retriever, policy=AttributePolicy(default="allow"))

engineer = Principal(id="deepa", attributes={"role:engineering"})
results = guard.retrieve("compensation", principal=engineer, k=5)
# results excludes salary-1 — deepa doesn't have role:hr

for entry in guard.audit_log.tail(5):
    print(entry.principal_id, entry.allowed_ids, entry.denied_ids)
```

Run `python examples/basic_example.py` for a fuller walkthrough.

## Vector-store connectors

```python
from marshal_ai import GroupPolicy, RetrievalGuard
from marshal_ai.connectors.mongodb import from_mongodb_atlas

retriever = from_mongodb_atlas(collection, embed=my_embedder, index="vector_index")
guard = RetrievalGuard(retriever, policy=GroupPolicy(), audit_sink=sink)
guard.retrieve("Q3 forecast", principal)   # filtered *inside* $vectorSearch
```

| Store | Connector | The policy becomes |
|---|---|---|
| MongoDB Atlas Vector Search | `connectors.mongodb.from_mongodb_atlas` | `$vectorSearch` `filter` |
| Google Cloud Firestore | `connectors.firestore.from_firestore` | `FieldFilter` on `find_nearest` |
| PostgreSQL + pgvector | `connectors.pgvector.from_pgvector` | bound `jsonb` predicates |
| Qdrant | `connectors.qdrant.from_qdrant` | `Filter(must=[FieldCondition])` |
| Pinecone | `connectors.pinecone.from_pinecone` | metadata `filter` |
| Elasticsearch | `connectors.elasticsearch.from_elasticsearch` | kNN `filter` |
| Weaviate | `connectors.weaviate.from_weaviate` | `Filter.by_property` |
| LanceDB | `connectors.lancedb.from_lancedb` | prefiltered `where` |

Pushdown is an optimization, never the enforcement. `RetrievalGuard`
re-checks every document, and a filter a connector can't translate safely
isn't pushed down at all. Only scalar values pass, so nothing can be
smuggled in as a store operator. pgvector and LanceDB build their queries
with bound parameters or escaped literals. With pgvector you can also put
Row-Level Security on the table, so the database enforces access too.
MongoDB and pgvector are tested against real servers in CI, Qdrant and
LanceDB run for real in-process, and Firestore builds real SDK queries.
Run `python examples/connectors_example.py`.

## Chroma and LangChain retrievers

`RetrievalGuard` wraps *any* `(query, k) -> list[Document]` callable. Two
adapters turn real vector stores into exactly that shape — governance,
audit, and pushdown all work over genuine backend results, not a toy list:

```python
import chromadb
from marshal_ai import AttributePolicy, Principal, RetrievalGuard
from marshal_ai.adapters import from_chroma_collection

collection = chromadb.EphemeralClient().create_collection("docs")
collection.add(
    ids=["policy-1", "salary-1"],
    documents=["General leave policy...", "Q3 comp review..."],
    metadatas=[{"note": "public"}, {"acl": ["role:hr"]}],
)

guard = RetrievalGuard(
    retriever=from_chroma_collection(collection),
    policy=AttributePolicy(default="allow"),
)
engineer = Principal(id="deepa", attributes={"role:engineering"})
results = guard.retrieve("compensation", principal=engineer, k=5)
# excludes salary-1 — real Chroma results, filtered by the same ACL policy
```

A `GroupPolicy` pushes its filter down into Chroma's native `where` clause
automatically (the adapter accepts `filter=`), so the store never even
returns documents the principal can't see — and `RetrievalGuard` still
re-checks every candidate afterward (defense in depth).

For LangChain, wrap any `BaseRetriever` (including
`VectorStore.as_retriever()`):

```python
from marshal_ai.adapters import from_langchain_retriever

guard = RetrievalGuard(
    retriever=from_langchain_retriever(my_vectorstore.as_retriever()),
    policy=AttributePolicy(default="allow"),
)
```

Needs the `chroma` / `langchain` extra respectively. Run
`python examples/chroma_example.py` for the full Chroma walkthrough
(offline, `EphemeralClient`, no API key).

## An agent acting for a user

```python
from marshal_ai import AttributePolicy, DelegatedPolicy, Principal, RetrievalGuard

bot = Principal("support-bot", {"role:support"})
alice = Principal("alice", {"role:customer"})

guard = RetrievalGuard(retriever, policy=DelegatedPolicy(AttributePolicy()), audit_sink=sink)
guard.retrieve("refund policy", bot.acting_for(alice))  # only what *alice* may see
sink.query(on_behalf_of="alice")                        # everything any agent did for her
```

Every audit entry on every surface records the delegation chain
(`on_behalf_of`) next to the acting `principal_id`. Run
`python examples/delegation_example.py`.

## How `RetrievalGuard` works

- **`Document`** — the minimal shape Marshal needs: `id`, `content`,
  `metadata`. Zero framework dependencies.
- **`Principal`** — whoever is asking. Carries a flat set of `attributes`
  (roles, departments, clearance levels — shared across all three surfaces).
- **`Policy`** — `AttributePolicy` (list-valued `acl` metadata, post-filter
  only), `GroupPolicy` (scalar `group` metadata, can express itself as a
  native pushdown filter for retrievers that accept a `filter` keyword),
  `AllowAll` (audit only, the default), `RedactingPolicy` (strips
  content/metadata fields per principal).
- Async: `aretrieve()` alongside `retrieve()`.
