# pwman — Secure Programming Project Report (Draft)

**Course:** ICS0022 Secure Programming
**Project:** Secure Password Manager
**Repository:** https://github.com/huseynmirr/secprog-project

This is the Checkpoint 3 draft of the report. It covers the Introduction,
Implementation, Security Analysis, and Conclusion sections. Sections will
be extended for the final submission (notably: results of any additional
peer/self code review, and a short user-testing note).

---

## 1. Introduction

### 1.1 Problem and motivation

Password reuse and weak passwords remain one of the most common root
causes of account compromise, and the usual fix — "use a unique, strong
password for every account" — is only practical if something other than
human memory stores those passwords. A password manager moves that
burden from the user's memory to a single, strongly protected secret
(the master password) that unlocks everything else.

That concentration is also the design's biggest risk: a password manager
that is itself poorly built turns "all your passwords in one place" into
"all your passwords in one *breach*." The goal of this project was not
just to build a working password manager, but to build one where every
design decision is justified against a concrete threat, in the spirit of
this course.

### 1.2 Scope

`pwman` is a command-line password manager, implemented in **C** using
**libsodium**. It stores entries (name, username, password, notes) in a
single encrypted vault file (`vault.bin`), unlocked by one master
password. Supported commands:

- `pwman init` — create a new vault
- `pwman add <name>` — add an entry
- `pwman get <name>` — reveal one entry, including its password
- `pwman list` — list entry names only
- `pwman remove <name>` — delete an entry
- `pwman passwd` — rotate the master password

A GUI, multi-vault support, and cloud sync are explicitly out of scope —
the project targets a single local user, protecting a single vault file,
which keeps the threat model tractable enough to actually get right
rather than spreading effort thin across a larger surface.

### 1.3 Why C + libsodium

C was chosen because the course explicitly frames "secure programming"
around the hazards of systems languages (buffer overflows, memory
lifetime bugs, unchecked arithmetic) — building this project in a
memory-safe language would sidestep exactly the class of mistakes the
course is about. libsodium was chosen over raw OpenSSL specifically
*because* it narrows the ways this project's own code can misuse
cryptography: `crypto_pwhash` and `crypto_aead_xchacha20poly1305_ietf_*`
pick safe parameters and constructions internally, where OpenSSL's
lower-level EVP API would have required us to get several more decisions
right by hand (mode selection, IV/nonce handling, MAC verification
order). Minimizing the number of security-critical decisions left to
application code is itself a secure-programming practice, not just a
convenience.

---

## 2. Implementation

### 2.1 Architecture

```
User (terminal)
   |
   v
CLI / interface  ->  Auth module (Argon2id)  ->  Encryption module (XChaCha20-Poly1305)
   ^                                                      |
   |                                                      v
   +-------------------- Storage module <-----------------+
                              |
                              v
                      vault.bin (on disk)
```

(Full diagram with data-flow labels: `architecture.png`, from Checkpoint 1.)

The codebase is split into independent modules, each with one
responsibility, so that a change or a bug in one cannot silently violate
another's invariants:

| Module | File(s) | Responsibility |
|---|---|---|
| CLI | `src/main.c` | Parses commands, prompts for input, orchestrates the other modules. Holds **no** cryptographic logic itself. |
| Auth / crypto | `src/crypto.c` | Argon2id key derivation, XChaCha20-Poly1305 encrypt/decrypt. |
| Storage | `src/storage.c` | Vault file format, atomic writes, per-user access control (new in Checkpoint 3). |
| Entries | `src/entries.c` | Serializes/parses the list of entries to/from the plaintext blob that gets encrypted. |
| Validation | `src/validate.c` | Centralized input validation (new in Checkpoint 3). |
| Logging | `src/pwlog.c` | Structured, secret-free event logging (new in Checkpoint 3). |
| Secure memory | `src/secmem.c` | `mlock`/wipe helpers and process hardening (new in Checkpoint 3). |
| Terminal I/O | `src/term.c` | Reads input with or without echo. |

### 2.2 Vault format and cryptography (unchanged since Checkpoint 1/2)

```
[ magic "PWV1" (4B) ] [ salt (16B) ] [ opslimit, memlimit (8B) ] [ nonce (24B) ] [ ciphertext + Poly1305 tag ]
```

- **Key derivation:** Argon2id (`crypto_pwhash`), memory-hard and
  deliberately slow, so an attacker who steals `vault.bin` cannot brute
  force the master password quickly offline.
- **Encryption:** XChaCha20-Poly1305 (AEAD) — the Poly1305 tag means a
  wrong key *and* a tampered file are both detected as a decryption
  failure, not silently accepted.
- **Atomic writes:** every save writes to a temp file, `fsync`s it, then
  `rename()`s it over `vault.bin`, so a crash mid-write cannot leave a
  half-written, corrupted vault.

### 2.3 What Checkpoint 3 added

**Secure memory handling** (`secmem.c`, wired into `main.c` and
`storage.c`). Checkpoint 2 already wiped secrets with `sodium_memzero`
after use. Checkpoint 3 completes DESIGN.md's "vault in memory" row:

- `security_harden()`, called once at the very start of `main()`, calls
  `setrlimit(RLIMIT_CORE, 0)` so the process can never write a core dump
  — meaning a crash can no longer leave the master password, the derived
  key, or decrypted entries sitting in a core file on disk. It also
  opportunistically raises `RLIMIT_MEMLOCK` if the process is permitted
  to, since the default is often too small (frequently 64 KiB, the exact
  size of this project's plaintext buffer) for the `mlock` calls below to
  succeed.
- Every buffer that ever holds a master password, a derived key, or
  decrypted vault plaintext is now wrapped in `secure_lock()`/
  `secure_unlock()`: `secure_lock` calls `sodium_mlock`, asking the OS to
  never swap that memory page to disk; `secure_unlock` wipes the buffer
  and then calls `sodium_munlock`. Both are treated as best-effort —
  `mlock` can fail under a tight `RLIMIT_MEMLOCK` (common in containers),
  and failure is not fatal, since the wipe (the mitigation that matters
  most) still happens either way.

**Full input validation and sanitization** (`validate.c`). Checkpoint 2
validated only the entry *name*. Checkpoint 3 validates every field —
name, username, password, notes — through one shared function,
`validate_field()`, applied uniformly at every CLI entry point:

- Length is checked against the field's actual fixed-size buffer
  (rejecting, not silently truncating, an over-length value).
- Any raw control character (the whole C0 range `0x00`–`0x1F`, plus
  `0x7F`) is rejected outright, not merely stripped — this closes the
  file-format-injection risk a tab or newline would otherwise pose (see
  Security Analysis §3.2) and also blocks terminal escape sequences
  (`ESC`, `0x1B`) that a stored field could otherwise inject into the
  terminal when later echoed back by `get`.
- Rejections print a generic reason ("too long", "contains a control
  character") but **never** echo the rejected value back to the user —
  this matters because the rejected value is exactly the kind of string
  that might contain the escape sequence being rejected in the first
  place.

**Structured logging and generic error handling** (`pwlog.c`, and the
`ERR_UNLOCK`/`ERR_SAVE` constants in `main.c`). Every security-relevant
event — vault created, auth success/failure, vault saved, password
changed, validation rejections, access-control refusals — is appended to
`pwman.log` (created with `0600` permissions, next to the vault) as one
line: `<UTC timestamp> <EVENT> uid=<n> [detail]`. Every call site was
manually audited to confirm no secret (master password, derived key,
entry password, decrypted plaintext) is ever passed into `log_event()`;
this is also checked automatically by `tests/test_cli.sh`, which greps
the actual log file produced by a full test run for the actual secrets
used in that run. User-facing errors were simplified to be generic by
construction: for example, every vault-unlock failure path — wrong
password, missing file, tampered file, *and* the new ownership/
permission check below — now reports the identical message to the user
(`"Could not unlock vault (wrong master password, vault missing, or
vault inaccessible)."`), while the specific reason is recorded only in
the log, which only the vault owner can read.

**Per-user access control** (`storage.c`). This is a single-user local
CLI tool, not a multi-tenant service, so "per-user access control
enforced on every record operation" is implemented as: every operation
that touches the vault file (`vault_open`, and transitively `vault_save`
and `vault_change_password`) opens it through `secure_open_existing()`,
which:

1. Opens with `O_NOFOLLOW`, so a symlink planted at the vault's path is
   refused atomically by the kernel — closing the TOCTOU window a
   separate `lstat()`-then-`open()` check would leave open.
2. `fstat()`s the resulting file descriptor and refuses to proceed unless
   the file is a regular file, owned by the UID currently running
   `pwman`, and has **no** group or other permission bits set at all.
3. Logs an `ACCESS_DENIED` event (without naming the file) if any of
   this fails.

`vault_create()` was similarly hardened to `lstat()` (not `stat()`) the
target path, so it refuses to create a vault over an existing symlink —
dangling or not — rather than silently following it.

### 2.4 Known limitations (carried over from Checkpoint 2, still open)

- **Entry serialization** still uses a tab/newline-delimited text format
  rather than real JSON (see DESIGN.md). This is now *provably* safe
  against the file-format-injection risk it used to carry, because
  `validate.c` rejects every control character at input time — so no
  field can ever contain the tab or newline that the format uses as a
  separator. Swapping in a real JSON (de)serializer is still planned, as
  it would remove the current fixed field-count assumption, but it is no
  longer a security gap, only a format-flexibility one.
- **Fixed-size buffers / fixed vault path.** Entries are capped at 256,
  and the vault path is the constant `VAULT_PATH` ("vault.bin"), never
  taken from user input. This was a deliberate simplicity choice, and
  incidentally means there is no user-controlled file path anywhere in
  the program for a path-traversal attack to target (see §3.2).

---

## 3. Security Analysis

### 3.1 Threat model recap (from Checkpoint 1, still current)

| Area | Threat | Mitigation | Status |
|---|---|---|---|
| Master password | Offline brute force against a stolen vault | Argon2id KDF | Done (CP1) |
| Vault at rest | Theft / backup leak | XChaCha20-Poly1305 AEAD | Done (CP1) |
| Vault at rest | Tampering | Poly1305 auth tag, fails closed | Done (CP1) |
| Vault at rest | World-readable file | `0600` on creation | Done (CP1) |
| Vault in memory | Key/plaintext swapped to disk | `sodium_mlock` | **Done (CP3)** |
| Vault in memory | Key/plaintext in a crash core dump | `setrlimit(RLIMIT_CORE,0)`, `sodium_memzero` | **Done (CP3)** |
| Interface | Password in shell history / `ps` | Never accepted as a CLI argument | Done (CP1) |
| New in CP3 | File-format injection via a crafted field | Full input validation, reject control chars | **Done (CP3)** |
| New in CP3 | Another local user / planted symlink reading the vault | Per-user access control (owner+permission+`O_NOFOLLOW` check) | **Done (CP3)** |
| New in CP3 | Log file leaking a secret | Structured logging audited + tested to carry no secrets | **Done (CP3)** |

### 3.2 Command injection and path traversal — why they don't apply here, explicitly

The checkpoint brief calls these out specifically, so it's worth stating
plainly rather than leaving it implicit: **this program has no code path
for either.**

- **Command injection** requires passing user-controlled data to a
  shell or an exec-family call that interprets it (`system()`,
  `popen()`, `exec*()` with a shell). `pwman` calls none of these,
  anywhere in the codebase — there is no feature that shells out. Grep
  confirms it: `grep -rnw 'system\|popen\|execve\|execl\|execvp' src/`
  returns no function calls (only one unrelated English comment
  containing the word "system").
- **Path traversal** requires user input to reach a filesystem path
  (e.g. an entry name becoming part of a file path, allowing
  `../../etc/passwd`-style escapes). `pwman` has exactly one file path
  in the whole program, the constant `VAULT_PATH`, and it is never
  constructed from or influenced by user input (not argv, not an entry
  field, not an environment variable). Entry names are used only as
  *lookup keys inside* the single already-encrypted vault file, never as
  path components.

Given that, the validation work in Checkpoint 3 was directed at the
injection risk that *does* exist for this program's actual design: a
crafted field corrupting the internal tab-delimited serialization format
(§2.3), which is a real, concrete analogue of "injection" for this
specific file format, and is now closed.

### 3.3 Adversary model

| Adversary | Capability | Can they succeed? |
|---|---|---|
| Remote attacker with no local access | Network only | No attack surface — `pwman` makes no network connections. |
| Another local user on the same machine | Can read files they have permission to, cannot read root/other-user files | Blocked by `0600` permissions, enforced again in code (not just relied upon) by the per-user access control check — even if the vault's permissions were later loosened by mistake, `pwman` itself refuses to use it. |
| An attacker who steals `vault.bin` (e.g. from a backup) | Full read access to the ciphertext, offline, unlimited time | Must either guess the master password (slowed by Argon2id) or break XChaCha20-Poly1305 (not feasible). Cannot detect whether a guess is "close." |
| An attacker who can run arbitrary code as the same OS user | Full access to the process's memory while it runs | **Not fully mitigated**, and not claimed to be — if an attacker already has arbitrary code execution as the same user, they can read the process's memory directly regardless of `mlock`/`memzero` timing. `mlock` and `memzero` reduce the *window* and the *residue* (swap, core dumps, memory reused by a later process) but are not presented as a defense against a live, co-resident attacker. This is a standard, acknowledged limit of userspace secret handling without OS/hardware-level secure enclaves, which are out of scope for this project. |

### 3.4 What was deliberately *not* done, and why

- **No rate limiting / lockout on repeated wrong master passwords.**
  `pwman` is a local CLI tool with no network exposure; an attacker who
  can already run it as the vault's owner gains nothing from a lockout
  that a remote brute-force attacker trying to log into a web service
  would be stopped by. The actual brute-force defense here is Argon2id's
  cost, which applies per *attempt* regardless of lockouts.
- **No network transport security work.** Out of scope — there is no
  network code in this project.
- **No encryption of the log file.** The log never contains secrets (see
  §2.3's audit and the automated check in `tests/test_cli.sh`), so it
  doesn't need the same confidentiality guarantee as the vault; it is
  still restricted to `0600` as defense in depth.

---

## 4. Conclusion (draft)

Checkpoint 3 closes out every item that was flagged as a known gap at
the end of Checkpoint 2: memory holding secrets is now locked and
provably wiped, every field is validated at the point of input rather
than only the entry name, every security-relevant event is logged
without ever logging a secret (checked by an automated test, not just
asserted), and the vault file is protected by an access-control check
enforced in code rather than left entirely to filesystem permissions.
The project also now has an automated test suite — 45 unit-level checks
and 27 CLI-level checks, all passing — covering encryption/decryption
correctness, tamper detection, authentication failure paths, and
input-validation edge cases, so these properties can be re-verified
automatically rather than re-argued by hand on every change.

The two things most worth doing before a final submission are: (1)
swapping the entry serializer for a real JSON format, now that doing so
is a flexibility improvement rather than a security fix, since the
injection risk it used to carry is already closed by input validation;
and (2) a short independent review pass (ideally by someone who hasn't
been staring at this code) specifically targeting the adversary-model
table in §3.3, to check whether any of the "not fully mitigated" or
"deliberately not done" calls deserve a second look given the actual
grading rubric's expectations.

---

## Appendix: how to reproduce the test results in §4

```bash
sudo apt-get install -y build-essential libsodium-dev
make
make test
```

Expected output: `45/45 checks passed` (unit tests) and `27/27 checks
passed` (CLI integration tests).
