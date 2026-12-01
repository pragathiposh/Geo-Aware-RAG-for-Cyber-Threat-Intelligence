"""Semantic + lexical candidate fusion and cross-encoder reranking."""

from __future__ import annotations

import math
from collections import defaultdict

from langchain_core.documents import Document

from app.rag.bm25_retriever import CTIBM25Retriever
from app.rag.document_identity import get_chunk_id, get_source_record_id
from app.rag.geo_role_ranker import GeoRoleRanker
from app.rag.metadata_filter import CTIMetadataFilter
from app.rag.query_parser import CTIQueryParser
from app.rag.reranker import CTIReranker
from app.rag.retriever import RAGRetriever


class CTIHybridRetriever:
    """Fuse FAISS and BM25 chunk candidates, then rerank the leading pool.

    ``weighted`` preserves the original score-normalization strategy. ``rrf``
    combines ranked lists using weighted Reciprocal Rank Fusion. Candidate
    identity is always chunk-level; source-record identity remains available
    separately for citations, grouping, and evaluation.
    """

    FUSION_STRATEGIES = {"weighted", "rrf"}
    GEOGRAPHIC_MODES = ("baseline", "boost", "expanded")
    MAX_GEOGRAPHIC_ADDITIONS = 3
    geographic_additions: int | None = None

    def __init__(
        self,
        vector_store_path: str = "data/vector_store_phase1",
        semantic_weight: float = 0.7,
        lexical_weight: float = 0.3,
        reranker_model_name: str = "cross-encoder/ms-marco-MiniLM-L-6-v2",
        fusion_strategy: str = "weighted",
        rrf_k: int = 60,
        geographic_additions: int | None = None,
    ) -> None:
        if not math.isfinite(semantic_weight) or semantic_weight < 0:
            raise ValueError("Semantic weight must be finite and non-negative.")
        if not math.isfinite(lexical_weight) or lexical_weight < 0:
            raise ValueError("Lexical weight must be finite and non-negative.")
        total_weight = semantic_weight + lexical_weight
        if total_weight <= 0:
            raise ValueError("At least one retrieval weight must be greater than zero.")
        if fusion_strategy not in self.FUSION_STRATEGIES:
            raise ValueError(f"fusion_strategy must be one of {sorted(self.FUSION_STRATEGIES)}")
        if rrf_k <= 0:
            raise ValueError("rrf_k must be greater than zero.")
        if geographic_additions is not None and geographic_additions < 0:
            raise ValueError("geographic_additions must be non-negative.")

        self.semantic_weight = semantic_weight / total_weight
        self.lexical_weight = lexical_weight / total_weight
        self.fusion_strategy = fusion_strategy
        self.rrf_k = rrf_k
        self.geographic_additions = geographic_additions

        self.semantic_retriever = RAGRetriever(vector_store_path=vector_store_path)
        self.documents = self.semantic_retriever.vector_store.documents
        self.geographic_postings = self.build_geographic_postings(self.documents)
        self.bm25_retriever = CTIBM25Retriever(documents=self.documents)
        self.reranker = CTIReranker(model_name=reranker_model_name)

    @staticmethod
    def get_document_id(document: Document) -> str:
        """Compatibility alias for source-record identity."""
        return get_source_record_id(document).casefold()

    @staticmethod
    def get_chunk_id(document: Document) -> str:
        return get_chunk_id(document)

    @classmethod
    def normalize_scores(
        cls,
        results: list[tuple[Document, float]],
    ) -> dict[str, float]:
        """Min-max normalize scores per stable chunk ID."""
        if not results:
            return {}
        scores = [float(score) for _, score in results]
        low, high = min(scores), max(scores)
        normalized: dict[str, float] = {}
        for document, score in results:
            value = 1.0 if high == low else (float(score) - low) / (high - low)
            chunk_id = get_chunk_id(document)
            normalized[chunk_id] = max(normalized.get(chunk_id, float("-inf")), value)
        return normalized

    @classmethod
    def fuse_candidates(
        cls,
        semantic_results: list[tuple[Document, float]],
        lexical_results: list[tuple[Document, float]],
        *,
        strategy: str = "weighted",
        semantic_weight: float = 0.7,
        lexical_weight: float = 0.3,
        rrf_k: int = 60,
    ) -> list[tuple[Document, float]]:
        """Return a chunk-deduplicated, fused candidate ranking."""
        if strategy not in cls.FUSION_STRATEGIES:
            raise ValueError(f"Unknown fusion strategy: {strategy}")
        if rrf_k <= 0:
            raise ValueError("rrf_k must be greater than zero.")
        total = semantic_weight + lexical_weight
        if (not math.isfinite(total) or semantic_weight < 0
                or lexical_weight < 0 or total <= 0):
            raise ValueError("Fusion weights must be finite, non-negative, and non-zero in total.")
        semantic_weight /= total
        lexical_weight /= total

        # Keep the first instance for a chunk ID. Semantic results are loaded
        # first so duplicate BM25 objects cannot replace their provenance.
        documents: dict[str, Document] = {}
        for document, _ in [*semantic_results, *lexical_results]:
            documents.setdefault(get_chunk_id(document), document)

        fused: dict[str, float] = {}
        if strategy == "weighted":
            semantic_scores = cls.normalize_scores(semantic_results)
            lexical_scores = cls.normalize_scores(lexical_results)
            for chunk_id in documents:
                fused[chunk_id] = (
                    semantic_weight * semantic_scores.get(chunk_id, 0.0)
                    + lexical_weight * lexical_scores.get(chunk_id, 0.0)
                )
        else:
            for results, weight in (
                (semantic_results, semantic_weight),
                (lexical_results, lexical_weight),
            ):
                ranked_seen: set[str] = set()
                rank = 0
                for document, _ in results:
                    chunk_id = get_chunk_id(document)
                    if chunk_id in ranked_seen:
                        continue
                    ranked_seen.add(chunk_id)
                    rank += 1
                    fused[chunk_id] = fused.get(chunk_id, 0.0) + weight / (rrf_k + rank)

        ranked_ids = sorted(documents, key=lambda key: fused.get(key, 0.0), reverse=True)
        return [(documents[key], fused[key]) for key in ranked_ids]

    @staticmethod
    def build_geographic_postings(documents: list[Document]) -> dict[tuple[str, str], list[int]]:
        postings = defaultdict(list)
        for row, document in enumerate(documents):
            for location in GeoRoleRanker.supported_locations(document):
                postings[location].append(row)
        return dict(postings)

    def geographic_subset(self, query: str) -> list[int]:
        countries = CTIQueryParser.country_mentions(query)
        intent = GeoRoleRanker.infer_intent(CTIQueryParser.normalize_query(query))
        if len(countries) != 1 or not intent:
            return []
        country = CTIMetadataFilter.normalize_country(countries.pop())
        roles = GeoRoleRanker.roles_for_query(query, intent)
        postings = getattr(self, "geographic_postings", {})
        return sorted({row for role in roles for row in postings.get((country, role), ())})

    def geographic_addition_limit(self, candidate_k: int) -> int:
        if candidate_k < 5:
            return 0
        if self.geographic_additions is None:
            return min(self.MAX_GEOGRAPHIC_ADDITIONS, candidate_k // 5)
        return min(self.geographic_additions, candidate_k // 2)

    @staticmethod
    def expand_geographic_candidates(ranked, subset_results, candidate_k, limit):
        """Reserve tail slots for supported sources missing from fusion."""
        seen = {get_source_record_id(document) for document, _ in ranked}
        additions = []
        for document, score in subset_results:
            source_id = get_source_record_id(document)
            if source_id in seen:
                continue
            additions.append((document, score))
            seen.add(source_id)
            if len(additions) >= limit:
                break
        insertion = candidate_k - len(additions)
        return ranked[:insertion] + additions + ranked[insertion:]

    def rank_geographic_subset(self, query, subset_results, rows, strategy):
        subset_lexical = self.bm25_retriever.retrieve(query, top_k=len(rows), subset=rows)
        return self.fuse_candidates(
            subset_results,
            subset_lexical,
            strategy=strategy,
            semantic_weight=self.semantic_weight,
            lexical_weight=self.lexical_weight,
            rrf_k=self.rrf_k,
        )

    def retrieve_candidates(
        self,
        query: str,
        candidate_k: int = 20,
        filters: dict[str, str] | None = None,
        fusion_strategy: str | None = None,
        geographic_mode: str = "expanded",
    ) -> list[tuple[Document, float]]:
        """Order candidates for the reranker, scoring geographic additions within their subset."""
        if not query or not query.strip():
            raise ValueError("Query cannot be empty.")
        if candidate_k <= 0:
            raise ValueError("candidate_k must be greater than zero.")
        strategy = fusion_strategy or self.fusion_strategy
        if strategy not in self.FUSION_STRATEGIES:
            raise ValueError(f"fusion_strategy must be one of {sorted(self.FUSION_STRATEGIES)}")
        if geographic_mode not in self.GEOGRAPHIC_MODES:
            raise ValueError(f"geographic_mode must be one of {self.GEOGRAPHIC_MODES}")

        query = query.strip()
        expansion_limit = self.geographic_addition_limit(candidate_k) if geographic_mode == "expanded" else 0
        subset = self.geographic_subset(query) if expansion_limit else []
        if subset and filters:
            subset = [row for row in subset if CTIMetadataFilter.matches(self.documents[row], filters)]
        if subset:
            semantic, subset_results = self.semantic_retriever.retrieve_semantic_with_subset(
                query, top_k=candidate_k, subset=subset,
            )
        else:
            semantic = self.semantic_retriever.retrieve_semantic(query, top_k=candidate_k)
            subset_results = []
        lexical = self.bm25_retriever.retrieve(query, top_k=candidate_k)
        candidates = self.fuse_candidates(
            semantic,
            lexical,
            strategy=strategy,
            semantic_weight=self.semantic_weight,
            lexical_weight=self.lexical_weight,
            rrf_k=self.rrf_k,
        )
        if filters:
            candidates = [
                item for item in candidates
                if CTIMetadataFilter.matches(item[0], filters)
            ]
        if geographic_mode == "baseline":
            return candidates
        ranked = self.rank_geographic_candidates(
            query, candidates, strategy=strategy, rrf_k=self.rrf_k,
        )
        if subset_results:
            subset_ranked = self.rank_geographic_subset(query, subset_results, subset, strategy)
            return self.expand_geographic_candidates(ranked, subset_ranked, candidate_k, expansion_limit)
        return ranked

    @staticmethod
    def rank_geographic_candidates(
        query: str,
        candidates: list[tuple[Document, float]],
        *,
        strategy: str,
        rrf_k: int,
    ) -> list[tuple[Document, float]]:
        """Apply the query's geographic role boost to an existing fusion pool."""
        normalized_query = CTIQueryParser.normalize_query(query)
        intent = GeoRoleRanker.infer_intent(normalized_query)
        countries = CTIQueryParser.country_mentions(query)
        if intent and len(countries) == 1:
            # Weighted scores have a ceiling of 1; RRF has a lower ceiling.
            score_ceiling = 1 / (rrf_k + 1) if strategy == "rrf" else 1.0
            return GeoRoleRanker.rerank(
                candidates, country=countries.pop(), intent=intent,
                boost_weight=0.25 * score_ceiling,
                query=query,
            )
        return candidates

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        filters: dict[str, str] | None = None,
        candidate_k: int = 20,
        fusion_strategy: str | None = None,
        rerank_candidate_k: int | None = None,
    ) -> list[tuple[Document, float]]:
        """Retrieve candidates and return cross-encoder relevance scores.

        Candidate ranking controls which documents enter the bounded reranker pool;
        returned scores are raw cross-encoder relevance logits, not probabilities.
        """
        if top_k <= 0:
            raise ValueError("top_k must be greater than zero.")
        rerank_k = candidate_k if rerank_candidate_k is None else rerank_candidate_k
        if rerank_k <= 0:
            raise ValueError("rerank_candidate_k must be greater than zero.")
        candidates = self.retrieve_candidates(
            query=query,
            candidate_k=candidate_k,
            filters=filters,
            fusion_strategy=fusion_strategy,
        )
        pool = [document for document, _ in candidates[:rerank_k]]
        return self.reranker.rerank(query=query, documents=pool, top_k=top_k)
