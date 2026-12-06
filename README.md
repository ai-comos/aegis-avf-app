# aegis-avf-app

Android Virtualization Framework (AVF) host application (`MainActivity.java`) for the **Google Pixel 10 Pro**, booting a protected Microdroid pVM (`DEBUG_LEVEL_NONE`) and verifying CNSA 2.0 `ML-DSA-87` freshness quotes over `AF_VSOCK` (`port 50001`).

## How It Works

* **Protected VM Configuration:** Configures a protected VM (`setProtectedVm(true)`, `DEBUG_LEVEL_NONE`, `256 MiB` memory) targeting `libaegis_payload.so` and runs `runAttestQuote` upon `onPayloadStarted`.
* **Challenge-Bound Freshness Quote:** Connects to `AF_VSOCK` port `50001` using `AGPQ`-framed messages, fetches the `ML-DSA-87` public key (`OP_PUBKEY`), sends a 32-byte `SecureRandom` challenge (`OP_ATTEST`) to receive `SEALED_QUOTE_V1` + `4627B` signature, verifies via `OP_VERIFY`, and sends `OP_QUIT` for clean enclave teardown.

## Repository Layout

* `app/src/main/java/io/aegissovereign/avf/MainActivity.java` — AVF host controller, `AF_VSOCK` client framing, and quote verification flow.
* `.gitignore` — Excludes `.gradle/`, `local.properties`, `.idea/`, `app/build/`, and local enclave asset staging.

## Status & IP Notice

* Verified hardware prototype / `v1` baseline for testing on 16 KB-page-size Android (`pKVM`).
* Part of the **Aegis Sovereign** stack (`aegissovereign.io` / `@aegissovereign-ai`), developed by Andrew Nguyen (Orion Vaytris) — **Aegis Sovereign Pty Ltd** (Australia), Australian Provisional Patent Application No. `2026904043` (priority date 4 December 2026).

## Related aegis-avf-app Repositories

* **`ai-comos/aegis-sovereign-architecture`** — Dual-plane deterministic safety runtime specification, 64-byte cache-aligned gate ABI (`omega_gate_abi.hpp`), formal invariants (`FORMAL_INVARIANTS.md`), and standalone WORM ledger verifier (`verify_worm_chain.py`).
* **`ai-comos/aegis-pixel-pkvm`** — Rust `no_std` protected Microdroid pVM enclave payload (`libaegis_payload.so`) for Google Pixel 10 Pro using CNSA 2.0 `ML-DSA-87` and `ML-KEM-1024`, Secretkeeper-derived instance secrets, 16 KB ELF alignment, and `VERIFIED_PKVM_MANIFEST.txt`.
* **`ai-comos/aegis-avf-app`** — Android Virtualization Framework (AVF) host application (`MainActivity.java`) booting a protected Microdroid pVM (`DEBUG_LEVEL_NONE`) over `AF_VSOCK` (`port 50001`) to request and verify `SEALED_QUOTE_V1` freshness quotes.

Website: [aegissovereign.io](https://aegissovereign.io/) | Channel: [@aegissovereign-ai](https://youtube.com/@aegissovereign-ai)
