"""Audit a canonical FAISS store and compare geographic candidate recall."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import mean, median
from time import perf_counter

from app.rag.document_identity import get_source_record_id
from app.rag.geo_role_ranker import GeoRoleRanker
from app.rag.hybrid_retriever import CTIHybridRetriever
from app.rag.loader import load_canonical_cti_csv
from app.rag.metadata_filter import CTIMetadataFilter
from app.rag.query_parser import CTIQueryParser
from app.rag.retrieval_evaluation import ranked_source_ids, recall_at_k
from app.threat_analysis.cti_schema import GeographicEvidenceRole, GeographicEvidenceStatus


QUERY_TEMPLATES = {
    "victim": "Which cyber attacks affected organizations in {country}?",
    "actor": "Which threat actors originate from {country}?",
    "infrastructure": "Which attack infrastructure was hosted in {country}?",
}
CUTOFFS = (5, 10, 20)


def audit_index(documents, csv_path):
    source_documents = load_canonical_cti_csv(csv_path)
    source_rows = {
        doc.metadata["source_row"]: (
            get_source_record_id(doc),
            json.loads(doc.metadata["canonical_cti"])["geographic_evidence"],
        )
        for doc in source_documents
    }
    covered_rows = set()
    chunks_with_evidence = 0
    for doc in documents:
        row = doc.metadata["source_row"]
        evidence = json.loads(doc.metadata["canonical_cti"])["geographic_evidence"]
        if source_rows[row] != (get_source_record_id(doc), evidence):
            raise ValueError(f"Indexed geographic evidence differs from source row {row}")
        covered_rows.add(row)
        chunks_with_evidence += bool(evidence)
    if covered_rows != source_rows.keys():
        raise ValueError("Some source rows have no indexed chunks")

    counts = Counter(
        (claim["role"], claim["status"])
        for _, evidence in source_rows.values()
        for claim in evidence
    )
    return {
        "indexed_chunks": len(documents),
        "chunks_with_evidence": chunks_with_evidence,
        "source_rows": len(source_rows),
        "source_rows_with_evidence": sum(bool(evidence) for _, evidence in source_rows.values()),
        "claims_by_status": {
            status.value: sum(counts[role.value, status.value] for role in GeographicEvidenceRole)
            for status in GeographicEvidenceStatus
        },
        "claims_by_role_and_status": {
            role.value: {
                status.value: counts[role.value, status.value]
                for status in GeographicEvidenceStatus
            }
            for role in GeographicEvidenceRole
        },
    }


def reviewed_positive_sets(label_path):
    dataset = json.loads(label_path.read_text(encoding="utf-8"))
    positives = defaultdict(set)
    for row in dataset["records"]:
        for claim in row["expected"]:
            if claim["status"] == "supported" and claim.get("country"):
                for intent, roles in GeoRoleRanker.ROLE_GROUPS.items():
                    if claim["role"] in roles:
                        positives[intent, claim["country"]].add(row["source_record_id"])
    return positives


def diagnose_misses(retriever, query, country, intent, missing, candidate_k, baseline_sources):
    if not missing:
        return []
    documents = retriever.documents
    subset = retriever.geographic_subset(query)
    semantic, subset_semantic = retriever.semantic_retriever.retrieve_semantic_with_subset(
        query, top_k=len(documents), subset=subset,
    )
    ranked_lists = {
        "faiss": semantic,
        "bm25": retriever.bm25_retriever.retrieve(query, top_k=len(documents)),
    }
    subset_sources = {get_source_record_id(documents[row]) for row in subset}
    subset_ranked = (
        retriever.rank_geographic_subset(query, subset_semantic, subset, retriever.fusion_strategy)
        if subset else []
    )
    unseen_sources = list(dict.fromkeys(
        source_id for doc, _ in subset_ranked
        if (source_id := get_source_record_id(doc)) not in baseline_sources
    ))
    diagnostics = []
    for source_id in sorted(missing):
        chunks = [doc for doc in documents if get_source_record_id(doc) == source_id]
        ranks = {
            name: next((rank for rank, (doc, _) in enumerate(ranked, 1)
                        if get_source_record_id(doc) == source_id), None)
            for name, ranked in ranked_lists.items()
        }
        if not chunks:
            reason = "absent_from_index"
        elif all(rank is None or rank > candidate_k for rank in ranks.values()):
            reason = "outside_candidate_depth"
        else:
            reason = "excluded_after_candidate_generation"
        diagnostics.append({
            "source_id": source_id,
            "baseline_miss_reason": reason,
            "indexed_chunks": len(chunks),
            "has_matching_supported_evidence": any(
                GeoRoleRanker.evidence_score(doc, country=country, intent=intent) > 0
                for doc in chunks
            ),
            "passes_source_country_filter_if_applied": any(
                CTIMetadataFilter.matches(doc, {"countries": country}) for doc in chunks
            ),
            "eligible_for_geographic_subset": source_id in subset_sources,
            "unseen_geographic_source_rank": (
                unseen_sources.index(source_id) + 1 if source_id in unseen_sources else None
            ),
            "unfiltered_first_chunk_rank": ranks,
        })
    return diagnostics


def evaluate(retriever, positives, candidate_k, repeats):
    parser = CTIQueryParser()
    reports = []
    modes = retriever.GEOGRAPHIC_MODES
    for (intent, country), relevant in sorted(positives.items()):
        query = QUERY_TEMPLATES[intent].format(country=country)
        if parser.parse(query)["country"] != country or GeoRoleRanker.infer_intent(query) != intent:
            raise ValueError(f"The ranker cannot resolve the evaluation query {query!r}")
        candidate_times = defaultdict(list)
        total_times = defaultdict(list)
        results = {}
        for repeat in range(repeats + 1):
            start_mode = repeat % len(modes)
            for mode in modes[start_mode:] + modes[:start_mode]:
                started = perf_counter()
                ranked = retriever.retrieve_candidates(query, candidate_k=candidate_k, geographic_mode=mode)
                candidates_ready = perf_counter()
                documents = [doc for doc, _ in ranked]
                final = retriever.reranker.rerank(query, documents[:candidate_k], top_k=5)
                finished = perf_counter()
                if repeat:
                    candidate_times[mode].append((candidates_ready - started) * 1000)
                    total_times[mode].append((finished - started) * 1000)
                results[mode] = (documents, final)

        variants = {}
        for mode, (documents, final) in results.items():
            pool_sources = set(ranked_source_ids(documents))
            variants[mode] = {
                "candidate_chunks": len(documents),
                "positive_ids_in_pool": sorted(relevant & pool_sources),
                "positive_ids_in_reranker_pool": sorted(
                    relevant.intersection(ranked_source_ids(documents[:candidate_k]))
                ),
                "candidate_recall": {
                    str(k): recall_at_k(ranked_source_ids(documents[:k]), relevant, k)
                    for k in CUTOFFS
                },
                "final_recall_at_5": recall_at_k(
                    ranked_source_ids([doc for doc, _ in final]), relevant, 5,
                ),
                "candidate_ms": candidate_times[mode],
                "through_reranker_ms": total_times[mode],
            }
        reports.append({
            "query": query,
            "country": country,
            "intent": intent,
            "reviewed_positive_ids": sorted(relevant),
            "variants": variants,
            "baseline_misses": diagnose_misses(
                retriever, query, country, intent,
                relevant - set(variants["baseline"]["positive_ids_in_pool"]),
                candidate_k,
                set(ranked_source_ids(results["baseline"][0])),
            ),
        })
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", default="data/vector_store_phase1")
    parser.add_argument("--csv", default="data/raw/csv/1_otx_threat_intel.csv")
    parser.add_argument("--labels", type=Path, default=Path("data/evaluation/phase3_geographic.json"))
    parser.add_argument("--candidate-k", type=int, default=20)
    parser.add_argument("--latency-repeats", type=int, default=3)
    parser.add_argument("--geographic-additions", type=int, help="Override the expansion budget, capped at half the reranker pool")
    parser.add_argument("--output", type=Path, help="Write the JSON report to a new file")
    args = parser.parse_args()
    if args.candidate_k <= 0 or args.latency_repeats <= 0:
        parser.error("--candidate-k and --latency-repeats must be positive")
    if args.geographic_additions is not None and args.geographic_additions < 0:
        parser.error("--geographic-additions must be non-negative")

    positives = reviewed_positive_sets(args.labels)
    if not positives:
        parser.error("The labels contain no reviewed supported country and role pairs")
    retriever = CTIHybridRetriever(vector_store_path=args.index, geographic_additions=args.geographic_additions)
    index_audit = audit_index(retriever.documents, args.csv)
    queries = evaluate(retriever, positives, args.candidate_k, args.latency_repeats)
    report = {
        "index": args.index,
        "source_csv": args.csv,
        "labels": str(args.labels),
        "label_scope": "Manually reviewed positive sample with incomplete corpus judgments",
        "fusion_strategy": "weighted",
        "candidate_k_per_retriever": args.candidate_k,
        "rerank_candidate_k": args.candidate_k,
        "geographic_addition_limit": retriever.geographic_addition_limit(args.candidate_k),
        "latency_repeats_after_warmup": args.latency_repeats,
        "filters": {},
        "embedding_device": str(retriever.semantic_retriever.embedding_model.model.device),
        "reranker_device": str(retriever.reranker.model.device),
        "faiss_search_device": retriever.semantic_retriever.vector_store.search_device,
        "reviewed_query_source_matches": sum(map(len, positives.values())),
        "index_audit": index_audit,
        "summary": {
            variant: {
                "macro_candidate_recall": {
                    str(k): mean(item["variants"][variant]["candidate_recall"][str(k)] for item in queries)
                    for k in CUTOFFS
                },
                "matches_in_candidate_pools": sum(
                    len(item["variants"][variant]["positive_ids_in_pool"]) for item in queries
                ),
                "matches_in_reranker_pools": sum(
                    len(item["variants"][variant]["positive_ids_in_reranker_pool"]) for item in queries
                ),
                "macro_final_recall_at_5": mean(
                    item["variants"][variant]["final_recall_at_5"] for item in queries
                ),
                **{
                    f"median_{stage}": median(
                        time for item in queries for time in item["variants"][variant][stage]
                    )
                    for stage in ("candidate_ms", "through_reranker_ms")
                },
            }
            for variant in retriever.GEOGRAPHIC_MODES
        },
        "queries": queries,
    }
    result = json.dumps(report, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as output:
            output.write(result + "\n")
    print(result)


if __name__ == "__main__":
    main()
