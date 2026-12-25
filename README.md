# Agentic Authorization Lab
Research prototype for synthetic authorization evidence, not a production security system.

## Windows / Anaconda Navigator
1. Open Anaconda Navigator and launch CMD.exe Prompt from the environment of your choice (Python 3.10–3.12 recommended).
2. Unzip this folder and use `cd /d C:\path\to\agentic_prototype` (replace with your extracted folder path).
3. Run `python -m pip install -r requirements.txt`.
4. Run `python -m streamlit run app.py`.
5. Open http://localhost:8501 if the browser does not open automatically.

No API keys, real transactions, quantum computer, or GPU required. Install dependencies from PyPI; internet is needed for installation only. The dashboard itself is local.

## What is implemented
- Actual ML-DSA-65 signing and verification using dilithium-py, not HMAC or a mock signature.
- Deterministic JSON serialization for the supported data (not a full RFC 8785 implementation).
- Action binding, validity windows, fresh authority challenge, epoch changes, fail-closed behaviour, single-use nonce, sequential cumulative plan limits.
- Separate authorization records and signed boundary receipts; hash chain and signed local Merkle checkpoints; JSON export.
- Attack demonstrations and a simplified deterministic timing comparison.

## Limitations
- Not production ready, not independently audited, and not a benchmark or formal verification.
- In-memory state, no durable database, no independent witness, no remote attestation, no real payment rail or cloud integration, no LLM, no TLS/ML-KEM implementation.
- The cache-age slider and timing experiment are synthetic. Cached mode deliberately illustrates the residual revocation window.
- Fresh mode is synchronous in-process, not a distributed authority or atomic bank settlement. Concurrent requests, external bypasses and source lag are not tested.
- The attack scenarios alter shared demo state. Reset before a clean demonstration.
- Exported signatures are hex encoded; verification is done inside the app using session keys, which are discarded on reset. Do not use demo keys for real systems.
