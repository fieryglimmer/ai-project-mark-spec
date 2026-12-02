# 60-Second How-To: Test & Share SuiteMark Free Provenance (`c2pa-mark` & `c2pa-verify`)

SuiteMark lets **developers, modders, artists, writers, and studios** attach cryptographic `ES256` authorship proof, machine-readable `--do-not-train` rights reservations (`EU AI Act Art. 53(1)(c)` / C2PA), and offline-verifiable `EU AI Act Art. 50` certificates **without mutating source files or breaking build hashes**.

---

## Option A: 10-Second Browser Demo (Zero Install)
1. Open **https://suitemark.org** on any desktop or phone browser.
2. Enter a **Human DID** (e.g., `did:web:yourname.example`), **AI Model**, and **AI Lines / Total Lines** (e.g., `25` / `100`).
3. Click **1. Sign Commit (--do-not-train)** to generate a real NIST `P-256` (`ES256`) signature in browser WebCrypto.
4. Click **2. Verify Art. 50 Certificate** to confirm `Article 50(4)` compliance (`>= 5%` human oversight), then click **3. Simulate Tamper Attack** to watch signature verification reject tampered metrics.

---

## Option B: 60-Second Local CLI Demo (`c2pa-mark` & `c2pa-verify`)

```bash
# 1. Install globally from crates.io (includes c2pa-mark, c2pa-verify, and c2pa-mcp)
cargo install c2pa-project-cli

# 2. Generate a P-256 test key & sign HEAD out-of-tree in refs/notes/c2pa
export C2PA_SIGNING_KEY_HEX=\$(openssl rand -hex 32)
c2pa-mark --commit HEAD --human-did "did:web:creator.example" --model "claude-sonnet-4-6" --ai-lines 25 --total-lines 100 --do-not-train

# 3. Verify commit & emit EU AI Act Article 50 certificate (pass your compressed P-256 public key hex)
c2pa-verify --range HEAD --public-key-hex "\$C2PA_PUBLIC_KEY_HEX"
```

---

## Shareable Discord / Reddit / Forum Blurb (Copy & Paste)
> Want a free, open-source (`MIT OR Apache-2.0`) way to stamp cryptographic `--do-not-train` (`EU AI Act Art. 53(1)(c)`) and human-oversight proof onto your code, mods, or creative projects without touching source files or build hashes?
> Try the 10-second zero-install browser demo here: **https://suitemark.org** (or `cargo install c2pa-project-cli` • full 60s guide: **https://suitemark.org**).
