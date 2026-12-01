"""Evidence-aware geographic candidate ranking for CTI retrieval."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from app.rag.metadata_filter import CTIMetadataFilter


VICTIM_ROLES = {
    "victim_location",
    "target_location",
    "incident_location",
}

ACTOR_ROLES = {"claimed_actor_origin"}
INFRASTRUCTURE_ROLES = {"infrastructure_location"}


class GeoRoleRanker:
    """Boost documents with explicit, supported geographic evidence."""

    ROLE_GROUPS = {
        "victim": VICTIM_ROLES,
        "actor": ACTOR_ROLES,
        "infrastructure": INFRASTRUCTURE_ROLES,
    }

    @staticmethod
    def infer_intent(query: str) -> str | None:
        text = query.casefold()

        if re.search(
            r"\b(?:servers?|infrastructure|hosting|hosted|"
            r"command.and.control|c2|proxy|proxies)\b",
            text,
        ):
            return "infrastructure"

        if re.search(
            r"\b(?:attackers?|threat actors?|adversaries|"
            r"groups?)\b.{0,60}\b(?:from|based|originat)",
            text,
        ) or re.search(
            r"\b(?:origin|attribution|operate from)\b",
            text,
        ):
            return "actor"

        if re.search(
            r"\b(?:target(?:s|ed|ing)?|victims?|affected|"
            r"breaches?|attacks?|incidents?)\b",
            text,
        ):
            return "victim"

        return None

    @classmethod
    def roles_for_query(cls, query: str, intent: str) -> set[str]:
        """Honor explicit victim, target, and incident wording within the victim intent."""
        roles = cls.ROLE_GROUPS[intent]
        if intent != "victim":
            return roles
        explicit = {
            role for pattern, role in (
                (r"\bvictims?\b", "victim_location"),
                (r"\btarget(?:s|ed|ing)?\b", "target_location"),
                (r"\bincidents?\b", "incident_location"),
            )
            if re.search(pattern, query, re.IGNORECASE)
        }
        return explicit or roles

    @staticmethod
    def _evidence(document: Any) -> list[dict]:
        metadata = getattr(document, "metadata", {}) or {}
        canonical = metadata.get("canonical_cti", {})

        if isinstance(canonical, str):
            try:
                canonical = json.loads(canonical)
            except (ValueError, TypeError):
                canonical = {}

        if not isinstance(canonical, dict):
            canonical = {}

        evidence = canonical.get(
            "geographic_evidence",
            metadata.get("geographic_evidence", []),
        )

        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except (ValueError, TypeError):
                return []

        if not isinstance(evidence, list):
            return []

        return [e for e in evidence if isinstance(e, dict)]

    @classmethod
    def supported_locations(cls, document: Any) -> dict[tuple[str, str], float]:
        """Return confidence by normalized country and exact supported role."""
        locations: dict[tuple[str, str], float] = {}

        for claim in cls._evidence(document):
            status = str(claim.get("status", "")).casefold()
            role = str(claim.get("role", "")).casefold()
            claim_country = CTIMetadataFilter.normalize_country(
                claim.get("country", "")
            )

            if status != "supported":
                continue

            if not claim_country:
                continue

            try:
                confidence = float(claim.get("confidence", 0.75))
            except (TypeError, ValueError):
                continue

            if not math.isfinite(confidence):
                continue

            if confidence > 0:
                key = (claim_country, role)
                locations[key] = max(locations.get(key, 0.0), min(1.0, confidence))

        return locations

    @classmethod
    def evidence_score(
        cls, document: Any, *, country: str, intent: str, roles: set[str] | None = None,
    ) -> float:
        """Return a bounded boost for explicitly supported role evidence."""
        if intent not in cls.ROLE_GROUPS:
            raise ValueError(f"Unsupported geographic intent: {intent}")
        wanted_country = CTIMetadataFilter.normalize_country(country)
        if not wanted_country:
            return 0.0
        locations = cls.supported_locations(document)
        return max(locations.get((wanted_country, role), 0.0) for role in (roles or cls.ROLE_GROUPS[intent]))

    @classmethod
    def rerank(
        cls,
        candidates: list[tuple[Any, float]],
        *,
        country: str,
        intent: str,
        boost_weight: float = 0.25,
        query: str = "",
    ) -> list[tuple[Any, float]]:
        """Rerank fused candidates; preserve relative order on ties.

        Call on normalized/fused candidate scores, before cross-encoder
        reranking. This method does not change document metadata.
        """
        if not 0 <= boost_weight <= 1:
            raise ValueError("boost_weight must be within [0, 1]")
        if intent not in cls.ROLE_GROUPS:
            raise ValueError(f"Unsupported geographic intent: {intent}")
        roles = cls.roles_for_query(query, intent)

        ranked = []

        for index, (document, base_score) in enumerate(candidates):
            boost = cls.evidence_score(
                document,
                country=country,
                intent=intent,
                roles=roles,
            )

            combined = float(base_score) + boost_weight * boost
            ranked.append((index, document, combined))

        ranked.sort(key=lambda item: (-item[2], item[0]))

        return [
            (document, score)
            for _, document, score in ranked
        ]
