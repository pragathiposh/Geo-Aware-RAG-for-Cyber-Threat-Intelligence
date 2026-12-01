# Local launch on Ubuntu WSL2

Use the integration worktree and an existing CUDA-enabled Python environment. The tested interpreter is `~/geo-rag-venv/bin/python`. Set `GEORAG_PYTHON` to an absolute interpreter path if your environment lives elsewhere.

## Install the launch dependencies

From the repository root, run this once for a new checkout.

```bash
~/geo-rag-venv/bin/python -m pip install --target "$HOME/.local/share/georag-cti/deps" -r backend/requirements-wsl-launch.txt
```

Set `GEORAG_DEPS_DIR` to use another absolute dependency path. The default is on the WSL Linux filesystem. The pinned overlay supplies Uvicorn and the MITRE ATT&CK tools with their dependencies. The launcher adds it to Python's import path and leaves the existing virtual environment and CUDA Torch installation untouched. The overlay assumes the core retrieval and inference packages are already installed in the selected interpreter. The general-purpose `backend/requirements.txt` has a different Torch pin. Keep the tested CUDA environment for this procedure.

Tested on Python 3.14.4 and Windows Node.js 25.2.1 under WSL2 interop. The browser dashboard needs no Node install at runtime.

| Component | Tested version |
|---|---|
| PyTorch and bundled CUDA | 2.15.0+cu132 and CUDA 13.2 |
| FAISS CPU, rank-bm25 | 1.16.0, 0.2.2 |
| Sentence Transformers, Transformers | 6.3.0, 5.24.1 |
| Hugging Face Hub, Tokenizers, safetensors | 2.5.0, 0.23.3, 0.8.0 |
| LangChain Core, text splitters | 1.8.5, 1.2.0 |
| FastAPI, Starlette, Uvicorn | 0.165.0, 1.10.0, 0.52.3 |
| XGBoost, NumPy, pandas | 3.4.1, 2.5.5, 3.1.2 |
| SciPy, scikit-learn | 1.18.1, 1.9.1 |
| MITRE ATT&CK tools, Pydantic, Requests | 6.1.0, 2.14.4, 2.34.2 |
| pytest, HTTPX | 9.2.0, 0.29.0 |

The launcher defaults to cached model files. Cache these model snapshots before an offline demo.

| Model | Tested snapshot |
|---|---|
| `sentence-transformers/all-MiniLM-L6-v2` | `1110a243fdf4706b3f48f1d95db1a4f5529b4d41` |
| `cross-encoder/ms-marco-MiniLM-L-6-v2` | `233902d25c440f23af6f7d6e94d2946bac0bee0a` |
| `Qwen/Qwen2.5-1.5B-Instruct` | `989aa7980e4cf806f80c7fef2b1adb7bc71aa306` |

For a first online load, set `HF_HUB_OFFLINE=0 TRANSFORMERS_OFFLINE=0` and submit one query while online. The application loads models by repository ID and the snapshot table records the cache used in testing.

## Select or build the enriched index

The default is `backend/data/vector_store_phase1`. The verified build used the bundled OTX CSV, MITRE ATT&CK v20.1, an 800-character chunk size with 120-character overlap, and normalized 384-dimensional MiniLM vectors in `IndexFlatIP`. It contained 2,820 chunks, including 584 chunks covering 449 source rows with geographic evidence.

If the default index is missing, build into a new directory from `backend/`. Use the default output below or supply an unused directory under `../.local/georag-indexes/`. The builder refuses an existing output directory.

```bash
cd backend
python_bin="$HOME/geo-rag-venv/bin/python"
export PYTHONPATH="$HOME/.local/share/georag-cti/deps"
"$python_bin" download_mitre_attack.py
"$python_bin" build_vector_store.py --output data/vector_store_phase1
```

Use `GEORAG_VECTOR_STORE_PATH=/absolute/path/to/index` on the backend launch command to select a different trusted index. An index consists of `index.faiss`, `documents.pkl`, and `store_metadata.json`. Only load trusted indexes because the document store is pickled. The checked-in legacy index lacks the enriched geographic role metadata.

## Run and restart

From the repository root, run each command in a separate WSL terminal.

```bash
bash scripts/launch-local.sh backend
```

```bash
bash scripts/launch-local.sh frontend
```

Open `http://127.0.0.1:5173`. The backend binds to `127.0.0.1:8000` with one worker so model instances are reused across queries. The first query warms the pipeline. `/health` checks the service, and `/ready` becomes ready after pipeline initialization. Restart the backend with Ctrl-C and the same launch command. A missing or incomplete index returns HTTP 503. Place a complete index at the configured path and retry, or restart with a different path.

Set `CUDA_VISIBLE_DEVICES=""` on the backend command to force CPU inference. When CUDA is visible, MiniLM, the cross-encoder, and Qwen select it. The tested FAISS package searches on CPU.

## Demo checks

- Ask which users KYCShadow targeted in India and inspect the target role. Ask for Storm-2603's claimed actor origin in China and inspect the distinct origin role. Counts cover supported incident, target, and victim records.
- Ask about Kyber ransomware and follow an answer citation to its source card. The extractive mode shows Qwen-selected source excerpts; the fallback label identifies excerpts returned after a slow or unavailable generator. The app also labels insufficient evidence explicitly.
- Look up a CVE through the ranking form with network access to NVD and FIRST EPSS. This score is exploratory and uncalibrated. Upstream failure or timeout leaves local retrieval available.
- Generation defaults to a 120-second deadline, configurable via `GEORAG_GENERATION_TIMEOUT_SECONDS`. If a model call outlives the deadline, the query returns fallback excerpts and further requests avoid starting overlapping generation until the worker finishes.

Keep the ignored dependency overlay, generated enriched indexes and MITRE dataset local. Hugging Face caches belong outside the repository. Keep local test logs, browser profiles, and research or benchmark artifacts out of the integration commit.
