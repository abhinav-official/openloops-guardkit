# openloops-guardkit

Input guardrails for [`openloops`](https://github.com/jbarcosdev/openloops) agents. Adds three `Guard<'input'>` instances (`blockPhone`, `blockSecrets`, `blockIban`) in the exact same shape as `openloops`'s built-in `inputGuards`, an optional **redact mode** that masks matches and lets the run continue, and a one-call helper (`addGuardkit`) to attach everything to an `Agent`.

## Install

```bash
npm install openloops-guardkit openloops
```

## Quick Start

### Block mode (default)

Plug individual guards into `agent.addGuard(...)`, or register all three at once with `addGuardkit`:

```typescript
import { Agent } from 'openloops/core';
import { AgiLoop } from 'openloops/loops';
import { Actor } from 'nanosaas/common';
import { addGuardkit, blockPhone, inputGuards } from 'openloops-guardkit';

const agent = new Agent({ loop: new AgiLoop() });

// Option A: one-call helper (registers secrets -> IBAN -> phone)
addGuardkit(agent);

// Option B: individual guards, compatible with openloops's .withReply(...)
// agent.addGuard(blockPhone.withReply('Please keep phone numbers out of chat.'));
// agent.addGuard(inputGuards.blockSecrets);

const actor = Actor.fromClaims({ userId: 'user_123' });
const result = await agent.run({
  input: { message: 'Use ' + 'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz to authenticate.' },
  actor,
});
// Blocked before the model is called; result.data.lastAnswer is undefined
```

### Redact mode

In redact mode, guards replace matched sensitive spans (for example `[REDACTED:secret]`, `[REDACTED:iban]`, `[REDACTED:phone]`) and return `{ passed: true }` so the agent run continues safely:

```typescript
import { Agent } from 'openloops/core';
import { AgiLoop } from 'openloops/loops';
import { addGuardkit } from 'openloops-guardkit';

const agent = addGuardkit(new Agent({ loop: new AgiLoop() }), {
  mode: 'redact',
  onRedact: (event) => {
    console.log(event.guard, event.categories, event.count);
  },
});
```

> **How redact mode works with `openloops`:** `Agent.runInputGuards` passes a shared `InputGuardContext` across guards, while `Agent` keeps `currentMessage` internally and builds `RunContext` from it when the loop starts. When `mode: 'redact'` is enabled, `addGuardkit` updates `context.message`, `context.skillParams.userMessage`, and the user entry in `chat.messages`, and registers a `pre_execution` hook so `agent.currentMessage` is synced with the masked string before the loop runs.

---

## Guard Coverage & Trade-offs

### 1. `blockSecrets` / `redactSecrets`

**What it catches:**
- **Known API key & token shapes:** OpenAI (`sk-proj-...`, `sk-svcacct-...`, legacy `sk-...`), Anthropic (`sk-ant-...`), Stripe (`sk_live_...`, `sk_test_...`, `rk_live_...`, `whsec_...`), GitHub (`ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`, `github_pat_...`), GitLab (`glpat-...`), AWS Access Key IDs (`AKIA...`, `ASIA...`, `AROA...`, `AIDA...`), Google (`AIza...`), Slack (`xoxb-...`, etc.), npm (`npm_...`), PyPI (`pypi-AgEI...`), Hugging Face (`hf_...`), SendGrid (`SG....`), and other common provider keys (`gsk_`, `pplx-`, `lin_api_`, `re_`, `sbp_`).
- **Private keys, JWTs, auth headers, and DB credentials:** PEM/OpenSSH/PGP private key blocks (`-----BEGIN ... PRIVATE KEY-----`), JWTs validated to have JSON object header (`alg`/`typ`) and payload segments, `Bearer` / `Basic` / `Authorization:` tokens, `postgres://` / `mongodb://` / `mysql://` / `redis://` URIs with non-placeholder passwords, and key-value assignments where the label looks secret-related (`api_key=...`, `client_secret=...`) **or where the assigned value matches a known secret shape regardless of label** (e.g. `SEKRET=<known secret>`).
- **Unknown random tokens via Shannon entropy:** Contiguous tokens of 24+ characters with at least 3 character classes (including a digit) and Shannon entropy >= 3.8 bits/char (configurable via `createSecretsGuard({ entropyThreshold, minEntropyLength })`).
- **Adversarial obfuscation:** Secrets with inserted spaces (`sk_live_ 51Ab... GhIj...`, `A K I A ...`), split secrets across string concatenation (`"sk_live_..." + "51Ab..."`), line wraps (`part1: ...\npart2: ...`), zero-width character injection (`\u200B`), and Base64 / Base64url / hex / URL-encoded / `\xHH` / `\uHHHH` representations of known secret shapes.

**What it can miss:**
- Short passwords or low-entropy custom tokens under 24 characters without a known prefix or assignment label.
- Base64- or hex-encoded secrets that have *no* known prefix or assignment label (the decoder checks decoded text against known shapes, not raw entropy, to avoid flagging arbitrary binary blobs).
- Custom ciphers (such as XOR) and some non-standard encodings can still evade detection; the detector also joins and inspects split/obfuscated forms (including multi-line labeled parts) beyond naive checks.

**False positive edges:**
- Very long random-looking non-secret tokens with digits and mixed case/symbols (for example certain proprietary signed asset IDs) can cross the 3.8 bits/char entropy threshold; UUIDs, `scheme://` URIs, file paths, camelCase identifiers, git SHAs, documentation placeholders (`YOUR_API_KEY`, `<your-token>`), and benign Base64 JSON/text are explicitly filtered out.
- In rare cases, a real token that closely resembles a placeholder word (e.g. `test_...` in a `password=` assignment) can be skipped if its entropy is low.

---

### 2. `blockIban` / `redactIban`

**What it catches:**
- Valid IBAN numbers across 85+ ISO 13616 countries in continuous (`DE89370400440532013000`), space-grouped (`DE89 3704 0044 0532 0130 00`), hyphen-grouped (`DE89-3704-...`), or lowercase forms.
- Validates exact country length, check-digit range (`02`–`98`), BBAN digit presence, and the **ISO 7064 Mod 97-10** checksum (`remainder === 1`).

**What it can miss:**
- Non-IBAN bank identifiers (US routing/account numbers, UK sort codes, SWIFT/BIC codes).
- IBANs with typos that fail the mod-97 checksum or use a country code outside the ISO 13616 table.
- IBANs split across multiple lines or encoded in Base64/hex.

**False positive edges:**
- Almost zero in practice because an accidental match must simultaneously match a valid ISO 13616 country prefix, exact country length, at least 4 BBAN digits, and pass the 1-in-97 mod-97 checksum.

---

### 3. `blockPhone` / `redactPhone`

**What it catches:**
- International E.164 numbers (`+14155550199`, `+1 415-555-0199`, `+44 20 7946 0958`, `+91 98765 43210`) and `00`-prefixed international numbers (`0044 20 7946 0958`).
- Formatted North American and national numbers (`(415) 555-0199`, `415-555-0199`, `415.555.0199`, `415 555 0199`, `07700 900077`).
- Unformatted 7–15 digit numbers preceded by phone context (`phone`, `tel`, `mobile`, `call`, `whatsapp`, `sms`, `fax`, `contact`, `number`).

**What it can miss:**
- Bare unformatted numbers (like `4155550199`) without `+`, parentheses, separators, or phone context words.
- Vanity phone numbers containing letters (`1-800-FLOWERS`) or extensions separated by prose (`ext. 104`).
- Numbers obfuscated with spaces between every digit or encoded.

**False positive edges:**
- IPv4 addresses, ISO/EU dates, dotted version numbers, order IDs, timestamps, ZIP+4 codes, 3-2-4 SSN shapes, IBAN fragments, and 13–16 digit Luhn payment cards (including grouped and continuous test cards such as `4242 4242 4242 4242`) are explicitly filtered out.
- Multi-group hyphenated or dot-separated 10+ digit IDs that happen to look like `XXX-XXX-XXXX` (for example `100-200-3000`) will still be treated as phone numbers.

---

## Development

```bash
npm run typecheck
npm test        # runs all unit, corpus, adversarial, and offline Agent tests (no API key or DB)
npm run build
```

## License

MIT
