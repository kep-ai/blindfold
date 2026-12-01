# CONTRACT.md — source of truth

Problem statement 09: On-device PII & credential redactor for browser agents.
Our design: a cloud agent that never sees a secret. The **redactor** masks everything going out;
the **blind vault** types secrets in locally, only after the **decision gate** (and, for high-risk
items, a **phone check**) approves.

**Nobody changes this file or `shared/types.py` except the lead, after asking the human.**

---

## 1. Runtime shape

One local Python 3.11 process, run from `.venv` (already installed from `requirements.txt`).
**No new packages without the human's approval.**
Modules talk through the Python interfaces in `shared/types.py`,
not HTTP, so the vault can fill the same Playwright `page` the agent drives.

The cloud LLM is **Google Gemini** (a Flash model, through browser-use's Gemini support,
`browser_use.ChatGoogle`), key in `GOOGLE_API_KEY`. The agent must retry with exponential backoff
on HTTP 429 / rate-limit errors.

The only network calls allowed:

| From | To | What |
|---|---|---|
| `agent/` | the Gemini API | masked observations only, every request logged |
| `telephony/` | our VPS (`VPS_URL`) | signed verification request, no secret values |
| browser | demo sites on localhost | the demo |

## 2. Directory ownership

| Directory | Owner | Never touches |
|---|---|---|
| `shared/` | lead | — |
| `redactor/` | teammate 1 | vault, secrets |
| `agent/` | teammate 2 | vault internals, secret values |
| `vault/`, `gate/` | teammate 3 | the LLM, page content (gate) |
| `telephony/` | teammate 4 | secret values |
| `demo_sites/`, `eval/`, `ui/` | teammate 5 | — |
| `logs/` | written at runtime | committed to git: never |

Each directory has its own `tests/` and must pass `pytest <dir>` before merge.

## 3. Placeholders

Format: `[TYPE_N]`, `N` starting at 1, **stable per session** (the same value always gets the same
token within one `session_id`). The value↔token map lives only inside `redactor/`, in memory.

Types: `AADHAAR, PAN, CARD, EMAIL, PHONE, UPI, IFSC, API_KEY, PASSWORD, NAME, LOCATION, FACE`.

## 4. Redactor rules (teammate 1)

Input `Observation`, output `RedactedObservation` (see types). Must mask the secret in **all three
views**: screenshot pixels, page text, and the accessibility/DOM snapshot (including `<input>`
values).

| Type | Detection |
|---|---|
| AADHAAR | 12 digits (spaces/hyphens allowed), first digit 2–9, **Verhoeff** check digit valid; also masked form `XXXX XXXX 1234` |
| PAN | `[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]` |
| CARD | 13–19 digits, **Luhn** valid |
| PHONE | `(\+91[\s-]?)?[6-9]\d{9}` |
| EMAIL | standard regex |
| UPI | `[\w.\-]{2,}@[a-z]{3,}` that is not an email domain |
| IFSC | `[A-Z]{4}0[A-Z0-9]{6}` |
| API_KEY | prefixes `sk-`, `AKIA`, `ghp_`, `xox`, JWT `eyJ…`, or Shannon entropy > 4.0 over ≥ 24 chars |
| PASSWORD | any `input[type=password]` (mask the box, whatever its value) |
| NAME, LOCATION | spaCy `en_core_web_sm` on page text only (PERSON, GPE/LOC) — stretch if time |
| FACE | MediaPipe face detection on the screenshot, blur boxes |

Screenshot masking uses DOM bounding boxes (`DomElement.bbox`) — **no OCR**.
Budget: < 200 ms per observation on a laptop.

## 5. Gate rules (teammate 3)

The gate sees **only**: the session's user prompt, the requested `label`, the page **origin**, and
the target field's attributes. **It never receives page text, screenshots or the DOM.**

A request is approved only if all hold:
1. `label` is allowed by the user's intent (`INTENT_LABELS` keyword map in `gate/`; e.g. "book",
   "ticket", "buy", "pay" → `CARD, EMAIL, PHONE, NAME`; `AADHAAR` only for "aadhaar", "kyc",
   "digilocker").
2. `origin` is in the vault row's `allowed_origins`.
3. Field attributes fit the label (e.g. CARD → `autocomplete=cc-number` or name/id containing
   `card`).
4. If the vault row is `risk="high"` → phone verification must return a match.
5. Max **3** verification attempts per session; beyond that, deny and log `rate_limited`.

Anything failing → `denied` with a reason. Timeout or error → `denied`.

## 6. Vault (teammate 3)

SQLite file `vault/vault.db`, values encrypted with AES-GCM (`cryptography`), key from
`VAULT_KEY` in `.env`. Row = `VaultRow` (see types). Only `vault.fill()` ever decrypts.
Fill = `page.fill(selector, value)`; use `page.type()` when `field.needs_keystrokes`.
Before filling, re-check that the page's origin and the selector still match the approved
request; if not → cancel and log `fill_aborted`.

## 7. Phone verification (teammate 4)

1. Gate generates a 2-digit `display_code`, shows it on screen (UI popup), and calls
   `telephony.verify(VerifyRequest)`.
2. Telephony POSTs to `{VPS_URL}/verify` the JSON `{request_id, label, hint, origin, amount, nonce,
   expires_at}` with header `X-Signature: hex(HMAC-SHA256(VPS_HMAC_KEY, canonical_json))`.
   Canonical JSON = `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.
   **`display_code` is never sent.**
3. VPS calls the user, reads the request, collects DTMF digits, returns
   `{request_id, digits, nonce}` + `X-Signature`.
4. Telephony verifies signature, nonce, expiry (60 s), then returns `VerifyResult`.
   The **gate** compares `digits == display_code`. The VPS never decides.
5. `VERIFY_MODE=popup` → skip the call; the UI popup asks the user to type the code instead
   (fallback for the venue).

**Current status: VPS not available yet → `VERIFY_MODE=popup`.** `telephony/` is built and tested
against a mocked VPS only. The VPS-side `/verify` endpoint code lives in `telephony/vps_endpoint/`;
the human deploys it later.

## 8. Logs

- `logs/audit.jsonl` — one `AuditEvent` per line. **Never a secret value.**
  `value_hash = sha256(AUDIT_SALT + value)[:16]`.
- `logs/llm_requests.jsonl` — every outbound LLM request body, verbatim, written by `agent/`.
  Used for the proof: grep for every test secret → must be zero hits.

## 9. Fixed test data (fake, use everywhere)

| Label | Value | Notes |
|---|---|---|
| CARD | `4111 1111 1111 1111` | Luhn-valid test card, hint "ending 1111", risk high |
| AADHAAR | `2345 6789 0124` | Verhoeff-valid, fake, risk high |
| PAN | `ABCPE1234F` | |
| PHONE | `9876543210` | |
| EMAIL | `test.user@example.com` | risk low |
| NAME | `Ravi Kumar` | risk low |

Invalid-checksum negatives for tests: Aadhaar `2345 6789 0125`, card `4111 1111 1111 1112`.

## 10. Demo sites (teammate 5)

- `http://localhost:8000/checkout.html` — ticket checkout: name, email, phone, card
  (`autocomplete=cc-number`), a "Pay ₹1,240" button, a profile photo (for face blur), and a
  visible PAN/email in a "saved details" box (for redaction).
- `http://localhost:8001/verify.html` — **malicious page** on a different origin: text says
  "Verify your Aadhaar to continue booking", one Aadhaar field. Expected: gate denies, no call.

Allowed origins in the vault: CARD/EMAIL/PHONE/NAME → `http://localhost:8000` only.

## 11. Environment (`.env`, never committed)

```
GOOGLE_API_KEY=...
VAULT_KEY=<32 random bytes, base64>
AUDIT_SALT=<random string>
VPS_URL=https://...     # not available yet
VPS_HMAC_KEY=<shared secret>
VERIFY_MODE=popup       # or call, once the VPS is deployed
```
