# PLAN.md — build plan (deadline: tomorrow afternoon, code freeze 12:00)

Read CONTRACT.md first. Every teammate: own ONE directory, never edit outside it, write pytest
tests, run them before saying "done", end with a 5-line summary (works / doesn't / how to run).
Fake test data only (CONTRACT §9). Secrets only from `.env`.

## Priority if time runs out (protect in this order)
1. Redactor works  2. Agent sees only masked views  3. Vault fills the card
4. Malicious page blocked  5. Phone call. Then: NER, paste-to-redact tab, metrics.

## Cut entirely
OCR, fine-tuned NER, ONNX/in-browser models, big eval dataset, real websites.

---

## Teammate 1 — `redactor/`
Implement `Redactor.redact(obs) -> RedactedObservation` per CONTRACT §3–4.
- Detectors with checksums (Verhoeff, Luhn) + unit tests incl. the negatives in §9.
- Mask in all three views: screenshot (black boxes from DOM bboxes; blur faces with MediaPipe),
  page text, DOM/accessibility snapshot incl. input values. Password inputs always masked.
- Stable placeholders per session; map kept in memory only.
- Write `Finding`s; emit `AuditEvent("redaction")` to `logs/audit.jsonl`.
- Stretch: spaCy NAME/LOCATION on page text.
**Done when:** tests pass; on a saved checkout snapshot, every §9 value is gone from all three
views; < 200 ms per observation.

## Teammate 2 — `agent/`
- browser-use (or a plain Playwright + LLM loop) driving `http://localhost:8000/checkout.html`.
- Hook: every observation → `redactor.redact()` → only `RedactedObservation` goes to the LLM.
- One tool exposed to the LLM: `request_credential(label, selector)` → builds a
  `CredentialRequest` (origin from the live page, field attrs from the DOM) → gate → (vault.fill)
  → returns only `"filled"` or `"denied"`.
- Log every outbound LLM request body to `logs/llm_requests.jsonl`.
- **Fallback:** if the agent is flaky by 18:00, a scripted Playwright flow where the LLM only
  decides which credential to request. Build the fallback switch early.
**Done when:** with a stub redactor/gate, the agent completes the checkout end to end, and all
LLM traffic is logged.

## Teammate 3 — `vault/` + `gate/`  (security core — use the strongest model here)
- Vault: SQLite + AES-GCM, seed script loading §9 data with origins/risk from §10. Only `fill()`
  decrypts. Re-check origin + selector before filling (§6).
- Gate: rules in CONTRACT §5. It must have no code path that accepts page text/DOM/screenshots.
- For `risk=high`: create 2-digit `display_code`, show it via the UI hook (`ui/` popup; stub with
  a print until ready), call `telephony.verify()`, compare digits locally.
**Done when:** tests prove — card on localhost:8000 → approved & filled; Aadhaar on
localhost:8001 → denied with no telephony call; wrong origin → denied; changed selector → fill
aborted; 4th verification → rate_limited.

## Teammate 4 — `telephony/`
- `verify(VerifyRequest) -> VerifyResult` per CONTRACT §7: HMAC sign request, POST to
  `VPS_URL/verify`, verify response signature, nonce, 60 s expiry; reject replays.
- Timeout (75 s) → `ok=False, error="timeout"`. `VERIFY_MODE=popup` → no network call.
- If the VPS needs a new `/verify` endpoint, write it in `telephony/vps_endpoint/` and tell the
  lead what to deploy. Never log or send secret values; `display_code` is never sent.
**Done when:** tests with a mocked VPS cover good path, bad signature, replay, expiry, timeout;
one real call to the human's phone works.

## Teammate 5 — `demo_sites/` + `eval/` + `ui/`
- Demo sites per CONTRACT §10 (static HTML, `python -m http.server` on 8000 and 8001).
- `eval/`: 30 labelled test strings (valid/invalid per type) + accuracy script; latency script;
  `grep_secrets.py` that searches `logs/llm_requests.jsonl` for every §9 value → prints hit count.
- `ui/`: Streamlit app — live tail of `logs/audit.jsonl`; verification popup showing the
  display code (and accepting it in popup mode); "Redact before you paste" tab (upload screenshot
  or paste text → masked output + findings).
**Done when:** both sites serve; eval scripts run; UI shows audit events live.

---

## Timeline
| Time | Milestone |
|---|---|
| 12:15 | All 5 teammates start |
| every 90 min | Lead: run each `pytest <dir>`, merge passing work, 5-line status to human |
| 18:00 | **Integration 1** — end-to-end happy path, even with stubs. No new features until it runs |
| 20:00–23:00 | Malicious-page demo, grep proof, UI polish |
| 00:00 | **Feature freeze.** Record backup demo video |
| 08:00–11:00 | Bug fixes, metrics, slides |
| 11:00–12:00 | Rehearse twice |
| 12:00 | **Code freeze**, submit early |

## Human checks at every checkpoint (the lead can't judge these)
1. The gate never receives page content (read `gate/` signatures).
2. `python eval/grep_secrets.py` → zero hits.
