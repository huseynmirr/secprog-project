# pwman — final presentation plan (~10 min + Q&A)

Grading weights for the final presentation (15% of course grade):
- Technical correctness and depth of security analysis — 40%
- Quality and reproducibility of the live demonstration — 25%
- Quality of the written report, including referencing — 25%
- Presentation delivery and answers to questions — 10%

That means: **spend most of your 10 minutes on the security analysis,
not on walking through CLI commands.** The demo should be fast and
rehearsed; the explanation of *why* each design choice is secure is
where most of the grade is.

Suggested timing for a 10-minute slot:

| Time | Section |
|---|---|
| 0:00–1:00 | Overview and objectives |
| 1:00–3:00 | Architecture + implementation details (key components) |
| 3:00–6:30 | Security analysis (this is 40% of the grade — give it the most time) |
| 6:30–9:00 | Live demo |
| 9:00–10:00 | Challenges faced, wrap-up |
| (after) | Q&A |

---

## 1. Overview and objectives (~1 min)

Say, in your own words, roughly:

> "I built `pwman`, a command-line password manager in C using
> libsodium. One master password unlocks a single encrypted vault file
> holding your other credentials. The goal wasn't just to make it work —
> it was to justify every security decision against a specific threat,
> which is why the report has a full threat model and adversary table."

Mention: 3 checkpoints completed across the semester (Week 4 threat
model, Week 9 core implementation, Week 12 hardening pass), commit
history spread across all of them — this is proof of gradual
development, which the grading explicitly checks for.

## 2. Architecture + implementation details (~2 min)

Show `architecture.png` (or draw the diagram) and name the modules:

- CLI (`main.c`) — orchestrates only, no crypto logic itself
- Crypto (`crypto.c`) — Argon2id key derivation + XChaCha20-Poly1305
- Storage (`storage.c`) — vault format, atomic writes, access control
- Entries / Validate / Pwlog / Secmem — the supporting modules

One sentence each on **why** libsodium was chosen over raw OpenSSL:
it picks safe parameters internally, so your own code has fewer
chances to misuse the crypto.

## 3. Security analysis — the part worth the most points (~3.5 min)

This is 40% of the grade, so don't rush it. Walk through:

1. **The threat model table** (FINAL_REPORT.md §3.1) — threat → mitigation,
   one line each. Don't read all 10 rows; pick 4–5 representative ones
   (offline brute force → Argon2id, tampering → Poly1305 tag, vault-in-memory
   → mlock, access control → the `O_NOFOLLOW`+fstat check).
2. **Why command injection and path traversal don't apply** (§3.2) — this
   is a strong point to make out loud: you didn't just skip these, you
   verified with `grep` that there's no `system`/`exec*` call anywhere,
   and that there's exactly one file path in the whole program and it's
   never built from user input.
3. **The adversary model's honest limit** (§3.3, last row) — say plainly
   that a co-resident attacker with code execution as the same user can
   still read process memory; `mlock`/`memzero` reduce the window and
   residue, not eliminate the risk. Examiners tend to reward this kind
   of explicit, honest limitation far more than a claim of "fully secure."

## 4. Live demonstration (~2.5 min)

**Rehearse this exact sequence beforehand on the machine you'll present
on** — a demo that fails live costs you 25% of the grade, not just an
awkward moment. Run it once right before your slot if you can.

```bash
# clean start — delete any old vault.bin/pwman.log in the demo folder first
./pwman init
#   -> type a master password twice

./pwman add github
#   -> username: demo-user
#   -> password: (type something, it won't echo)
#   -> notes: demo entry

./pwman list
#   -> shows "github", no password visible — point this out explicitly

./pwman get github
#   -> now shows the password — "this is the one place it's revealed,
#       and only on an explicit request"

# show a wrong password is rejected:
./pwman list
#   -> type a WRONG master password -> rejected, generic error message

# show the log never contains a secret (this is the strongest visual
# moment of the whole demo):
cat pwman.log
#   -> point out: AUTH_SUCCESS / AUTH_FAILURE lines, timestamps, uid —
#       and that nowhere does the actual password appear

./pwman passwd
#   -> rotate the master password live, then list with the new one
```

If you have time, also show `make test` running live and ending in
`45/45` and `27/27 checks passed` — reproducibility is 25% of the grade
on its own, and a live, successful test run is the most convincing
version of that.

**Backup plan:** record a short terminal screen capture (asciinema or a
plain screen recording) in advance as a fallback in case of a live
failure (wrong machine, missing libsodium-dev, etc.). You don't need to
show it unless something breaks, but having it removes the single
biggest risk to your "reproducibility" score.

## 5. Challenges faced (~1 min)

Be concrete and specific — examiners can tell a rehearsed-sounding
generic answer from a real one. Honest material you actually
encountered:

- Getting `mlock` to succeed reliably — the default `RLIMIT_MEMLOCK` is
  often too small (64 KiB) for even one buffer, which is why
  `security_harden()` tries to raise it and treats failure as
  non-fatal rather than crashing.
- Closing the TOCTOU gap in the access-control check — an `lstat()`
  then `open()` leaves a race window; switching to `open(..., O_NOFOLLOW)`
  first, then `fstat()` on the resulting descriptor, closes it.
- Proving "no secret is ever logged" isn't just a code-review claim —
  writing an automated test that greps the actual log file for the
  actual secrets used in that test run, rather than trusting a manual
  audit alone.

## 6. Q&A prep — likely questions

Have short, confident answers ready for:

- *"Why not bcrypt/scrypt instead of Argon2id?"* — Argon2id won the
  Password Hashing Competition and is the current IETF-standardized
  recommendation (RFC 9106); it resists both GPU/ASIC and side-channel
  tradeoff attacks better than bcrypt, and libsodium exposes it directly
  via `crypto_pwhash`.
- *"What happens if the vault file is corrupted?"* — Poly1305
  authentication fails closed: decryption returns an error, not garbage
  plaintext, and the generic unlock-failure message is shown.
- *"Why C instead of a memory-safe language?"* — the course is
  specifically about secure programming in the presence of
  memory-unsafety hazards; see Introduction §1.4 of the report.
- *"What would you do with more time?"* — a real JSON-based entry
  format for flexibility (no longer a security requirement, since
  input validation already closed that gap — see §2.5), and a
  code-signing / integrity check on the binary itself.
- *"Is the repo public? Does the teaching team have access?"* — yes,
  the GitHub repo is public (`huseynmirr/secprog-project`), which
  satisfies the read-access requirement automatically.
