"""Test geographic role-aware ranking inside hybrid retrieval."""

import json
from types import SimpleNamespace

import pytest
from langchain_core.documents import Document

from app.rag.bm25_retriever import CTIBM25Retriever
from app.rag.hybrid_retriever import CTIHybridRetriever
from app.rag.retriever import RAGRetriever
from app.vector_db.faiss_store import FAISSVectorStore


def make_document(identifier, role, *, status="supported", country="India", source_id=None):
    return Document(
        page_content=f"CTI source {identifier}",
        metadata={
            "chunk_id": identifier,
            "source_record_id": source_id or identifier,
            "canonical_cti": json.dumps({
                "geographic_evidence": [{
                    "country": country,
                    "role": role,
                    "status": status,
                    "confidence": 0.9,
                }]
            }),
        },
    )


def make_retriever():
    actor = make_document("actor-1", "claimed_actor_origin")
    victim = make_document("victim-1", "victim_location")

    retriever = CTIHybridRetriever.__new__(CTIHybridRetriever)
    retriever.semantic_weight = 0.7
    retriever.lexical_weight = 0.3
    retriever.fusion_strategy = "weighted"
    retriever.rrf_k = 60

    # Avoid loading large embedding and reranking models.
    retriever.semantic_retriever = SimpleNamespace(
        retrieve_semantic=lambda query, top_k: [
            (actor, 0.8),
            (victim, 0.8),
        ]
    )

    retriever.bm25_retriever = SimpleNamespace(
        retrieve=lambda query, top_k: [
            (actor, 0.8),
            (victim, 0.8),
        ]
    )

    return retriever


def test_victim_query():
    retriever = make_retriever()

    results = retriever.retrieve_candidates(
        "Which attacks affected India?"
    )

    assert results[0][0].metadata["chunk_id"] == "victim-1"


def test_actor_query():
    retriever = make_retriever()

    results = retriever.retrieve_candidates(
        "Which threat actors originate from India?"
    )

    assert results[0][0].metadata["chunk_id"] == "actor-1"


def test_non_geographic_query():
    retriever = make_retriever()

    results = retriever.retrieve_candidates(
        "Explain CVE exploitation techniques"
    )

    assert results[0][0].metadata["chunk_id"] == "actor-1"


def test_multi_country_query_leaves_fusion_order_unchanged():
    retriever = make_retriever()
    query = "Which attacks targeted India and Japan?"

    assert retriever.retrieve_candidates(query) == retriever.retrieve_candidates(
        query, geographic_mode="baseline",
    )


def test_subset_bm25_keeps_global_scores_for_eligible_rows():
    documents = [
        Document(page_content="ransomware ransomware ransomware"),
        Document(page_content="ransomware was reported"),
        Document(page_content="malware analysis"),
        Document(page_content="report about backups"),
        Document(page_content="infrastructure update"),
    ]
    retriever = CTIBM25Retriever(documents)
    full = retriever.retrieve("ransomware")

    assert full[0][0] == documents[0]
    assert retriever.retrieve("ransomware", top_k=1, subset=[1, 2]) == [full[1]]


@pytest.mark.parametrize("query, role", [
    ("Which victims were in India?", "victim_location"),
    ("What were the targets in India?", "target_location"),
    ("Which incidents occurred in India?", "incident_location"),
])
def test_explicit_roles_boost_only_matching_evidence(query, role):
    candidates = [
        (make_document(candidate_role, candidate_role), 0.5)
        for candidate_role in ("victim_location", "target_location", "incident_location")
    ]
    ranked = CTIHybridRetriever.rank_geographic_candidates(query, candidates, strategy="weighted", rrf_k=60)

    assert ranked[0][0].metadata["chunk_id"] == role
    assert [score for _, score in ranked[1:]] == [0.5, 0.5]


def test_custom_expansion_budget_is_bounded_by_half_the_reranker_pool():
    retriever = make_retriever()
    assert retriever.geographic_addition_limit(20) == 3
    retriever.geographic_additions = 15
    assert retriever.geographic_addition_limit(20) == 10
    assert retriever.geographic_addition_limit(4) == 0


@pytest.mark.parametrize("fusion_strategy", ["weighted", "rrf"])
def test_role_boost_applies_before_cross_encoder_pool_is_cut(fusion_strategy):
    retriever = make_retriever()
    retriever.reranker = SimpleNamespace(
        rerank=lambda query, documents, top_k: [(documents[0], 3.5)],
    )

    results = retriever.retrieve(
        "Which attacks affected India?",
        top_k=1,
        fusion_strategy=fusion_strategy,
        rerank_candidate_k=1,
    )

    assert [doc.metadata["chunk_id"] for doc, _ in results] == ["victim-1"]
    assert results[0][1] == 3.5


def test_expansion_uses_supported_exact_roles_filters_and_unique_sources():
    ordinary = [make_document(f"normal-{i}", "general_mention") for i in range(20)]
    eligible = [
        make_document("match-1", "victim_location", source_id="match"),
        make_document("match-2", "victim_location", source_id="match"),
        make_document("match-3", "victim_location"),
        make_document("wrong-role", "target_location"),
        make_document("negated", "victim_location", status="negated"),
        make_document("ambiguous", "victim_location", status="ambiguous"),
        make_document("wrong-country", "victim_location", country="Japan"),
        make_document("filtered", "victim_location"),
    ]
    for doc in ordinary + eligible[:-1]:
        doc.metadata["industries"] = ["Healthcare"]
    store = FAISSVectorStore(dimension=2)
    store.add_documents(ordinary + eligible, [[1.0, 0.0]] * 20 + [[0.0, 1.0]] * len(eligible))
    semantic = RAGRetriever.__new__(RAGRetriever)
    queries = []

    def embed(query):
        queries.append(query)
        return [1.0, 0.0]

    semantic.embedding_model = SimpleNamespace(encode_single=embed)
    semantic.vector_store = store
    retriever = make_retriever()
    retriever.semantic_retriever = semantic
    retriever.documents = store.documents
    retriever.bm25_retriever = SimpleNamespace(retrieve=lambda query, top_k, **kwargs: [])
    retriever.geographic_postings = retriever.build_geographic_postings(store.documents)
    retriever.reranker = SimpleNamespace(
        rerank=lambda query, documents, top_k: [(doc, 0.0) for doc in documents],
    )

    query = "Which victims in India were affected?"
    baseline = retriever.retrieve_candidates(query, geographic_mode="baseline")
    results = retriever.retrieve(query, filters={"industries": "Healthcare"})
    assert queries == [query, query]
    assert [doc.metadata["chunk_id"] for doc, _ in results[:18]] == [
        doc.metadata["chunk_id"] for doc, _ in baseline[:18]
    ]
    assert [doc.metadata["chunk_id"] for doc, _ in results[18:]] == ["match-1", "match-3"]

    for ordinary_query in ("Explain ransomware", "Tell us about attacks", "Victims in India and Japan"):
        assert retriever.geographic_subset(ordinary_query) == []
        assert retriever.retrieve_candidates(ordinary_query) == retriever.retrieve_candidates(
            ordinary_query, geographic_mode="boost",
        )
