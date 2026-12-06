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
