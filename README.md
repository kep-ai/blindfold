# VPS /verify endpoint (human deploys this)

Stdlib-only Python 3.9+. Receives the signed POST from the laptop, places a phone call that
reads label/hint/origin/amount aloud, collects DTMF digits, returns signed
`{request_id, digits, nonce}`. It never receives the on-screen `display_code` and never decides.

## Files to copy to the VPS
Copy the whole `telephony/vps_endpoint/` folder (it has no imports from the rest of the repo).

## Environment variables (VPS side)
| Var | Required | Meaning |
|---|---|---|
| `VPS_HMAC_KEY` | yes | Shared secret. Must equal the laptop's `VPS_HMAC_KEY`. Generate: `python -c "import secrets;print(secrets.token_hex(32))"` |
| `CALLER` | no | `fake` (default, returns `FAKE_DIGITS`, places NO call) or `twilio` |
| `PORT` / `BIND_HOST` | no | default `8443` / `127.0.0.1` (keep loopback; put TLS proxy in front) |
| `FAKE_DIGITS` | no | digits the fake caller returns (default `00`) |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM`, `USER_PHONE` (E.164), `PUBLIC_BASE_URL` | with `CALLER=twilio` | Twilio credentials, caller id, the human's phone, and the public https base URL Twilio can reach |

## Steps
1. `scp -r telephony/vps_endpoint user@vps:~/blindfold_vps`
2. On the VPS: `cd ~ && python3 -m venv v && v/bin/pip install twilio` (only for `CALLER=twilio`).
3. Smoke test with no real call: `VPS_HMAC_KEY=... CALLER=fake python3 -m blindfold_vps.server`
   (or `cd blindfold_vps && VPS_HMAC_KEY=... python3 server.py`).
4. Real calls: export the Twilio vars above and `CALLER=twilio`. In Twilio, the number must be
   able to call `USER_PHONE` (trial accounts: verify that number first).
5. TLS: put Caddy/nginx in front, e.g. Caddyfile `your.domain { reverse_proxy 127.0.0.1:8443 }`.
   `PUBLIC_BASE_URL=https://your.domain` (Twilio posts DTMF results to `/twilio/gather/<id>`,
   signature-checked with the Twilio auth token; route that path through the proxy too).
6. Run under systemd or `nohup`. Open only 443.
7. On the laptop `.env`: `VPS_URL=https://your.domain`, `VPS_HMAC_KEY=<same key>`,
   `VERIFY_MODE=call`.

## Behaviour
- 401 bad/missing signature, 400 malformed or extra fields (e.g. a smuggled `display_code`),
  410 expired, 409 replayed nonce, 504 no answer, 502 call failure.
- Bodies and headers are never logged. One call at a time. Call is bounded by `expires_at`.
- Request fields are stripped to a safe charset before being spoken (no TwiML injection).

## Not verified
`TwilioCaller` is untested here (no account/public URL during development). The HTTP protocol,
signatures, expiry and replay handling are covered by `pytest telephony`; the first real call
needs a human-run check.
