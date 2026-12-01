import argparse
from pathlib import Path

from app.rag.loader import load_canonical_cti_csv
from app.preprocessing.cleaner import clean_documents
from app.preprocessing.splitter import split_documents
from app.embeddings.model import EmbeddingModel
from app.vector_db.faiss_store import FAISSVectorStore


CSV_PATH = "data/raw/csv/1_otx_threat_intel.csv"
DEFAULT_VECTOR_STORE_PATH = "data/vector_store_phase1"

EMBEDDING_DIMENSION = 384


parser = argparse.ArgumentParser(description="Build a canonical GeoRAG CTI vector store.")
parser.add_argument("--csv", default=CSV_PATH, help="Source OTX CSV path")
parser.add_argument("--output", default=DEFAULT_VECTOR_STORE_PATH, help="New output directory (must not already exist)")
parser.add_argument("--skip-attack-enrichment", action="store_true", help="Skip MITRE ATT&CK enrichment while retaining geographic evidence")
args = parser.parse_args()
output_path = Path(args.output)
if output_path.exists():
    raise FileExistsError(
        f"Refusing to overwrite existing vector store: {output_path}. "
        "Choose a new --output path."
    )

print("=" * 60)
print("BUILDING FULL CTI VECTOR STORE")
print("=" * 60)


# --------------------------------------------------
# 1. Load documents
# --------------------------------------------------

print("\n[1/6] Loading CTI documents...")

attack_enricher = None
if not args.skip_attack_enrichment:
    from app.collectors.mitre_attack import load_attack
    from app.threat_analysis.attack_enricher import ATTACKEnricher

    attack_enricher = ATTACKEnricher(load_attack())
documents = load_canonical_cti_csv(args.csv, attack_enricher=attack_enricher)

print(
    f"Loaded {len(documents)} documents."
)


# --------------------------------------------------
# 2. Clean documents
# --------------------------------------------------

print("\n[2/6] Cleaning documents...")

cleaned_documents = clean_documents(
    documents
)

print(
    f"Cleaned documents: "
    f"{len(cleaned_documents)}"
)


# --------------------------------------------------
# 3. Create chunks
# --------------------------------------------------

print("\n[3/6] Creating chunks...")

chunks = split_documents(
    cleaned_documents
)

print(
    f"Generated chunks: "
    f"{len(chunks)}"
)


if not chunks:
    raise RuntimeError(
        "No chunks were generated."
    )


# --------------------------------------------------
# 4. Load embedding model
# --------------------------------------------------

print("\n[4/6] Loading embedding model...")

embedding_model = EmbeddingModel()

print("Embedding model ready.")


# --------------------------------------------------
# 5. Generate embeddings
# --------------------------------------------------

print("\n[5/6] Generating embeddings...")

texts = [
    chunk.page_content
    for chunk in chunks
]

embeddings = embedding_model.encode(
    texts
)

print(
    f"Generated {len(embeddings)} embeddings."
)

print(
    f"Embedding dimension: "
    f"{len(embeddings[0])}"
)


# --------------------------------------------------
# 6. Build FAISS index
# --------------------------------------------------

print("\n[6/6] Building FAISS vector store...")

vector_store = FAISSVectorStore(
    dimension=EMBEDDING_DIMENSION
)

vector_store.add_documents(
    chunks,
    embeddings
)

print(
    f"Vectors stored: "
    f"{vector_store.index.ntotal}"
)


# --------------------------------------------------
# Save
# --------------------------------------------------

print("\nSaving vector store...")

output_path.mkdir(parents=True, exist_ok=False)
vector_store.save(
    str(output_path)
)

print(
    f"Vector store saved to: "
    f"{output_path}"
)


print("\n" + "=" * 60)
print("FULL VECTOR STORE BUILD COMPLETED")
print("=" * 60)
