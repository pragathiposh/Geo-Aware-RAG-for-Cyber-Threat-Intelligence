"""Tests for evidence-aware geographic ranking."""

import pytest
from langchain_core.documents import Document

from app.rag.geo_role_ranker import GeoRoleRanker


def doc(country, role, status="supported", confidence=0.9):
    return Document(
        page_content=f"Threat activity involving {country}",
        metadata={
            "canonical_cti": {
                "geographic_evidence": [{
                    "country": country,
                    "role": role,
                    "status": status,
                    "confidence": confidence,
                }]
            }
        },
    )


def test_victim_evidence_beats_actor_origin():
    victim = doc("India", "victim_location")
    actor = doc("India", "claimed_actor_origin")

    ranked = GeoRoleRanker.rerank(
        [(actor, 0.70), (victim, 0.70)],
        country="India",
        intent="victim",
    )

    assert ranked[0][0] is victim


def test_actor_query_prefers_actor_origin():
    victim = doc("India", "target_location")
    actor = doc("India", "claimed_actor_origin")

    ranked = GeoRoleRanker.rerank(
        [(victim, 0.70), (actor, 0.70)],
        country="India",
        intent="actor",
    )

    assert ranked[0][0] is actor


def test_negated_location_receives_no_boost():
    negated = doc("India", "victim_location", "negated")
    supported = doc("India", "victim_location")

    assert GeoRoleRanker.evidence_score(
        negated, country="India", intent="victim"
    ) == 0

    ranked = GeoRoleRanker.rerank(
        [(negated, 0.70), (supported, 0.70)],
        country="India",
        intent="victim",
    )

    assert ranked[0][0] is supported


def test_wrong_country_receives_no_boost():
    evidence = doc("Canada", "victim_location")

    assert GeoRoleRanker.evidence_score(
        evidence, country="India", intent="victim"
    ) == 0


def test_intent_detection():
    assert GeoRoleRanker.infer_intent(
        "Which attacks targeted India?"
    ) == "victim"

    assert GeoRoleRanker.infer_intent(
        "Threat actors originating from India"
    ) == "actor"

    assert GeoRoleRanker.infer_intent(
        "C2 servers hosted in India"
    ) == "infrastructure"


def test_invalid_boost_rejected():
    with pytest.raises(ValueError):
        GeoRoleRanker.rerank(
            [], country="India", intent="victim",
            boost_weight=2.0,
        )
