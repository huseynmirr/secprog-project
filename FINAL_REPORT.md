\thispagestyle{empty}
\begin{center}
\vspace*{2cm}
{\Large \textbf{TALLINN UNIVERSITY OF TECHNOLOGY}}\\[0.3cm]
{\large School of Information Technologies}\\[2.5cm]
{\Large \textbf{pwman --- Secure Command-Line Password Manager}}\\[0.3cm]
{\large Final Project Report}\\[0.3cm]
{\large ICS0022 Secure Programming, 2026/2027 Autumn Semester}\\[3cm]
{\large Huseyn Mirjavadov}\\[0.5cm]
{\large Lecturer: Ali Ghasempour}\\[3cm]
{\large Tallinn 2026}
\end{center}

\newpage

\tableofcontents

\newpage

## Abstract

`pwman` is a command-line password manager implemented in C using the
libsodium cryptographic library. Entries (service name, username,
password, notes) are stored in a single file, `vault.bin`, encrypted as
one blob with XChaCha20-Poly1305 under a key derived from a user-chosen
master password via Argon2id. This report documents the problem the
project addresses, the design and implementation of its six checkpoints'
worth of work (threat model and architecture, core functionality, and a
near-final hardening pass covering secure memory handling, full input
validation, structured logging, and access control), the security
analysis performed against the stated threat model, the automated test
suite used to verify these properties, and the conclusions drawn from
building it. The project repository, including full commit history, is
available at <https://github.com/huseynmirr/secprog-project>.

\newpage

## 1. Introduction

### 1.1 Problem and motivation

Password reuse and weak passwords remain one of the most common root
causes of account compromise. The standard mitigation — "use a unique,
strong password for every account" — is only practical if something
other than human memory stores those passwords. A password manager
moves that burden from the user's memory to a single, strongly
protected secret (the master password) that unlocks everything else.

That concentration is also the design's greatest risk: a password
manager that is itself poorly built turns "all your passwords in one
place" into "all your passwords in one *breach*." The objective of this
project was therefore not simply to build a working password manager,
but to build one in which every design decision is explicitly justified
against a concrete threat — in direct application of the secure
programming principles taught in this course: secure memory management,
encryption, input validation, and error handling.

### 1.2 Objectives and relevance to the course

The project's objectives, set out at Checkpoint 1 and carried through to
this final submission, were to:

1. Store user credentials with strong, modern authenticated encryption,
   never in plaintext.
2. Derive the encryption key from a master password using a
   deliberately slow, memory-hard key-derivation function, so that a
   stolen vault file cannot be brute-forced cheaply offline.
3. Handle secrets in memory defensively: wipe them after use, prevent
   them from being swapped to disk or captured in a crash dump.
4. Validate and sanitize every piece of user input, closing off
   injection risks specific to this program's own file format and
   command-line interface.
5. Enforce per-user access control on the vault file in code, rather
   than relying solely on filesystem permissions.
6. Log security-relevant events in a structured way without ever
   logging a secret, and fail with generic, non-leaking error messages.

Every one of these objectives maps directly onto a topic covered in the
ICS0022 lectures, which is why the project is organized, and was
developed, in step with the course schedule rather than as a single
end-of-semester push (see Section 2.1 of the project instructions, and
the commit history referenced in Section 4).

### 1.3 Scope

`pwman` is a command-line password manager targeting a single local
user protecting a single vault file on a single machine. Supported
commands:

- `pwman init` — create a new vault and set the master password
- `pwman add <name>` — add an entry (prompts for username, password, notes)
- `pwman get <name>` — decrypt the vault and reveal one entry, including its password
- `pwman list` — list entry names only (never prints passwords)
- `pwman remove <name>` — delete an entry
- `pwman passwd` — change the master password and re-encrypt the vault

A graphical interface, multi-vault support, multi-user sharing, and
cloud synchronization are explicitly out of scope. Restricting the
project to a single local user and a single vault file keeps the threat
model small enough to reason about completely, rather than spreading a
semester's worth of effort thinly across a much larger attack surface.

### 1.4 Why C and libsodium

C was chosen because the course frames "secure programming" specifically
around the hazards of systems languages — buffer overflows, memory
lifetime bugs, unchecked arithmetic, use-after-free. Building this
project in a memory-safe language would have sidestepped exactly the
class of mistake the course is about.

libsodium was chosen over raw OpenSSL specifically *because* it narrows
the number of ways this project's own code can misuse cryptography.
`crypto_pwhash` and `crypto_aead_xchacha20poly1305_ietf_*` select safe
parameters and constructions internally, whereas OpenSSL's lower-level
EVP API would require several more security-critical decisions to be
made correctly by hand (cipher-mode selection, nonce handling and
uniqueness, MAC verification ordering). Minimizing the number of
security-critical decisions left to application code is itself a secure
programming practice, not merely a convenience, and it is the same
reasoning that led libsodium itself to expose a small, "hard to misuse"
API surface rather than OpenSSL's much larger one [1][2].

\newpage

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

*(Full architecture diagram with data-flow labels, trust boundaries, and
the vault format breakdown: `architecture.png`, produced at Checkpoint
1 and unchanged since, as the module boundaries it documents did not
change.)*

The codebase is split into independent modules, each with a single
responsibility, so that a change or defect in one module cannot silently
violate another module's invariants:

| Module | File(s) | Responsibility |
|---|---|---|
| CLI | `src/main.c` | Parses commands, prompts for input, orchestrates the other modules. Contains **no** cryptographic logic itself. |
| Auth / crypto | `src/crypto.c` | Argon2id key derivation, XChaCha20-Poly1305 encryption/decryption. |
| Storage | `src/storage.c` | Vault file format, atomic writes, per-user access control. |
| Entries | `src/entries.c` | Serializes/parses the list of entries to and from the plaintext blob that gets encrypted. |
| Validation | `src/validate.c` | Centralized input validation applied at every CLI entry point. |
| Logging | `src/pwlog.c` | Structured, secret-free event logging. |
| Secure memory | `src/secmem.c` | `mlock`/wipe helpers and process-level hardening. |
| Terminal I/O | `src/term.c` | Reads input with the terminal echo disabled (or warns and falls back if not attached to a terminal). |

### 2.2 Vault format and cryptography

```
[ magic "PWV1" (4B) ] [ salt (16B) ] [ opslimit, memlimit (8B) ] [ nonce (24B) ] [ ciphertext + Poly1305 tag ]
```

- **Key derivation.** Argon2id (`crypto_pwhash`), the password-hashing
  algorithm selected by the Password Hashing Competition and standardized
  in RFC 9106 [3], is deliberately slow and memory-hard, so an attacker
  who obtains `vault.bin` cannot brute-force the master password quickly
  offline even with dedicated hardware (GPUs/ASICs gain comparatively
  little advantage against a memory-hard function). The per-vault salt
  and the chosen `opslimit`/`memlimit` cost parameters are stored
  alongside the ciphertext so that a vault created under one cost
  setting remains verifiable even if the program's default cost
  parameters change later.
- **Encryption.** XChaCha20-Poly1305 (RFC 8439's ChaCha20-Poly1305
  construction, extended to a 24-byte nonce to make random nonce
  generation safe without a counter [4]) is an authenticated-encryption
  (AEAD) construction: the Poly1305 tag means a wrong key *and* a
  tampered ciphertext are both detected as a decryption failure, not
  silently accepted as corrupted-but-valid plaintext.
- **Atomic writes.** Every save writes to a temporary file, `fsync`s it,
  then atomically `rename()`s it over `vault.bin`. This guarantees that a
  crash or power loss mid-write cannot leave a half-written, corrupted
  vault on disk — the old vault remains intact until the new one is
  completely and durably written.

### 2.3 Core functionality (Checkpoints 1–2)

Checkpoints 1 and 2 established the architecture above and a working
command-line interface covering all six commands, with basic
functional encryption/decryption, master-password authentication (the
vault unlocks only on successful Argon2id key derivation followed by a
successful AEAD decryption), and first-level input validation on the
entry name. This is the state verified in the Week 9 lab session and
documented in `PROGRESS.md`.

### 2.4 Hardening to a feature-complete state (Checkpoint 3)

**Secure memory handling** (`secmem.c`, used throughout `main.c` and
`storage.c`). Checkpoint 2 already wiped secrets with `sodium_memzero`
immediately after use. Checkpoint 3 completed the "vault in memory" row
of the Checkpoint 1 threat model:

- `security_harden()`, called once at the very start of `main()`, calls
  `setrlimit(RLIMIT_CORE, 0)` so the process can never write a core
  dump — a crash can therefore no longer leave the master password, the
  derived key, or decrypted entries sitting in a core file on disk. It
  also opportunistically raises `RLIMIT_MEMLOCK` where the process is
  permitted to, since the default limit is frequently too small
  (commonly 64 KiB — exactly the size of this project's plaintext
  buffer) for the `mlock` calls below to succeed.
- Every buffer that ever holds a master password, a derived key, or
  decrypted vault plaintext is wrapped in `secure_lock()`/
  `secure_unlock()`. `secure_lock()` calls `sodium_mlock`, asking the
  operating system never to swap that memory page to disk.
  `secure_unlock()` wipes the buffer with `sodium_memzero` and then
  calls `sodium_munlock`. Both are treated as best-effort: `mlock` can
  fail under a tight `RLIMIT_MEMLOCK` (common inside containers), and
  that failure is not treated as fatal, because the wipe — the
  mitigation that matters most — still happens unconditionally either
  way.

**Full input validation and sanitization** (`validate.c`). Checkpoint 2
validated only the entry name. Checkpoint 3 validates every field —
name, username, password, notes — through one shared function,
`validate_field()`, applied uniformly at every CLI entry point:

- Length is checked against the field's actual fixed-size buffer,
  rejecting (not silently truncating) an over-length value.
- Any raw control character — the entire C0 range (`0x00`–`0x1F`) plus
  `0x7F` (DEL) — is rejected outright rather than merely stripped. This
  closes the file-format-injection risk that a raw tab or newline byte
  would otherwise pose against the entry serialization format (see
  Section 3.2), and it also blocks terminal escape sequences (`ESC`,
  `0x1B`) that a stored field could otherwise later inject into the
  user's terminal when echoed back by `get`.
- Rejections print a generic reason ("too long", "contains a control
  character") but **never** echo the rejected value back to the user —
  this matters because the rejected value is exactly the kind of string
  that might contain the very escape sequence being rejected.

**Structured logging and generic error handling** (`pwlog.c`, and the
`ERR_UNLOCK`/`ERR_SAVE` constants in `main.c`). Every security-relevant
event — vault creation, authentication success/failure, vault saves,
password changes, validation rejections, and access-control refusals —
is appended to `pwman.log` (created with `0600` permissions, next to the
vault) as one line: `<UTC timestamp> <EVENT> uid=<n> [detail]`. Every
call site was manually audited to confirm that no secret (master
password, derived key, entry password, or decrypted plaintext) is ever
passed into `log_event()`; this guarantee is additionally checked
automatically, not just asserted, by `tests/test_cli.sh`, which greps
the actual log file produced by a full end-to-end test run for the
actual secret values used in that run. User-facing error messages were
simplified to be generic by construction: every vault-unlock failure
path — wrong password, missing file, a tampered file, and the
ownership/permission check below — now reports the identical message to
the user (`"Could not unlock vault (wrong master password, vault
missing, or vault inaccessible)."`), while the specific reason is
recorded only in the log file, which only the vault's owner can read.

**Per-user access control** (`storage.c`). `pwman` is a single-user
local CLI tool rather than a multi-tenant service, so "per-user access
control enforced on every record operation" (Section 4.2 of the project
instructions) is implemented as follows: every operation that touches
the vault file (`vault_open`, and transitively `vault_save` and
`vault_change_password`) opens it through `secure_open_existing()`,
which:

1. Opens with `O_NOFOLLOW`, so a symlink planted at the vault's path is
   refused atomically by the kernel at open time — this closes the
   time-of-check-to-time-of-use (TOCTOU) window that a separate
   `lstat()`-then-`open()` check would leave open.
2. Calls `fstat()` on the resulting file descriptor and refuses to
   proceed unless the file is a regular file, is owned by the UID
   currently running `pwman`, and has **no** group or other permission
   bits set at all.
3. Logs an `ACCESS_DENIED` event (without naming the file) if any of
   the above checks fail.

`vault_create()` was likewise hardened to call `lstat()` (not `stat()`)
on the target path, so it refuses to create a vault over an existing
symlink — dangling or not — rather than silently following it.

### 2.5 Known design limitations, and why they are acceptable

- **Entry serialization still uses a tab/newline-delimited text format
  rather than JSON** (see `entries.c` and `DESIGN.md`). This was
  originally flagged as a flexibility limitation with a latent
  injection risk: a stored field containing a raw tab or newline byte
  could corrupt the delimiter structure of the serialized blob. That
  risk is closed as of Checkpoint 3 — `validate.c` rejects every
  control character at input time, so no field can ever contain the
  byte the format uses as a separator. What remains is a genuine
  format-flexibility limitation (a fixed field count, no support for
  arbitrary nested data), not a security gap, and it was judged not
  worth the added complexity and additional attack surface of a full
  JSON parser for a project whose security requirements are already met
  by the simpler format.
- **Fixed-size buffers and a fixed vault path.** Entries are capped at
  256, and the vault path is the constant `VAULT_PATH` ("vault.bin"),
  never taken from user input. This was a deliberate simplicity choice
  and, as discussed in Section 3.2, incidentally means there is no
  user-controlled file path anywhere in the program for a path-traversal
  attack to target.

\newpage

## 3. Security Analysis

### 3.1 Threat model (established at Checkpoint 1, verified throughout)

| Area | Threat | Mitigation | Status |
|---|---|---|---|
| Master password | Offline brute force against a stolen vault | Argon2id KDF (memory-hard, tunable cost) | Done |
| Vault at rest | Theft / backup leak | XChaCha20-Poly1305 AEAD | Done |
| Vault at rest | Tampering | Poly1305 authentication tag, fails closed | Done |
| Vault at rest | World-readable file | `0600` permissions on creation | Done |
| Vault in memory | Key/plaintext swapped to disk | `sodium_mlock` | Done |
| Vault in memory | Key/plaintext captured in a crash core dump | `setrlimit(RLIMIT_CORE, 0)`, `sodium_memzero` | Done |
| Interface | Master password visible in shell history or `ps` output | Never accepted as a CLI argument; always read interactively with echo disabled | Done |
| Input | File-format injection via a crafted field | Full input validation, reject every control character | Done |
| Access | Another local user or a planted symlink reading/replacing the vault | Per-user access control (ownership + permission-bits + `O_NOFOLLOW` check) | Done |
| Operations | Log file leaking a secret | Structured logging, manually audited and automatically tested to carry no secrets | Done |

### 3.2 Command injection and path traversal: why they do not apply here

The project instructions call these two classes out specifically, so it
is worth stating plainly rather than leaving it implicit: **this
program has no code path for either.**

- **Command injection** requires passing user-controlled data to a
  shell, or to an exec-family call that interprets it (`system()`,
  `popen()`, `exec*()` invoked through a shell). `pwman` calls none of
  these anywhere in the codebase — there is no feature that shells out
  to anything. This was verified computationally, not just argued:
  `grep -rnw 'system\|popen\|execve\|execl\|execvp' src/` returns no
  matching function call (the single hit is an unrelated English
  comment containing the word "system").
- **Path traversal** requires user input to reach a filesystem path —
  for example, an entry name becoming part of a file path, allowing a
  `../../etc/passwd`-style escape. `pwman` has exactly one file path in
  the entire program, the constant `VAULT_PATH`, and it is never
  constructed from or influenced by user input (not `argv`, not an
  entry field, not an environment variable). Entry names are used only
  as lookup keys *inside* the single, already-encrypted vault file —
  never as filesystem path components.

Given that these two specific classes genuinely do not apply to this
program's design, the input-validation effort in Checkpoint 3 was
directed instead at the injection risk that *does* exist for this
program: a crafted field corrupting the internal tab-delimited
serialization format (Section 2.5), which is the real, concrete
analogue of "injection" for this specific file format and interface,
and which is now closed by rejecting every control character at input
time.

### 3.3 Adversary model

| Adversary | Capability | Outcome |
|---|---|---|
| Remote attacker with no local access | Network access only | No attack surface exists: `pwman` makes no network connections of any kind. |
| Another local user on the same machine | Can read files they have permission to; cannot read another user's files or root-owned files | Blocked by `0600` permissions on the vault, enforced a second time in application code by the per-user access-control check — so even if the vault's filesystem permissions were loosened by mistake, `pwman` itself independently refuses to use the file. |
| An attacker who obtains a copy of `vault.bin` (e.g. from a backup, a lost drive, or a cloud-sync leak) | Full, offline, unlimited-time read access to the ciphertext | Must either guess the master password (slowed substantially by Argon2id's memory-hard cost) or break XChaCha20-Poly1305 (not computationally feasible). The AEAD construction gives no signal about how "close" an incorrect guess was. |
| An attacker who can already run arbitrary code as the same OS user while `pwman` is running | Full access to the running process's memory | **Not fully mitigated, and not claimed to be.** If an attacker already has arbitrary code execution as the vault owner, they can read the process's memory directly, regardless of `mlock`/`memzero` timing. `mlock` and `memzero` reduce the *window* during which a secret exists unprotected and the *residue* left behind (in swap, or reused by a later unrelated process) — they are not presented as a defense against a live, co-resident attacker with code-execution capability. This is a standard, acknowledged limit of userspace secret handling without OS- or hardware-level secure enclaves, which are explicitly out of scope for this project (Section 1.3). |

### 3.4 What was deliberately not done, and why

- **No rate limiting or lockout on repeated wrong master-password
  attempts.** `pwman` is a local CLI tool with no network exposure; an
  attacker who can already run it as the vault owner gains nothing from
  a lockout mechanism, unlike a remote attacker brute-forcing a login
  endpoint over a network. The actual brute-force defense in this
  design is Argon2id's per-attempt computational cost, which applies
  identically regardless of any lockout policy.
- **No network transport security work.** Out of scope by design —
  there is no network code anywhere in this project.
- **No encryption of the log file.** The log never contains secrets
  (Section 2.4's audit, verified automatically by `tests/test_cli.sh`),
  so it does not require the same confidentiality guarantee as the
  vault itself. It is nonetheless restricted to `0600` permissions as
  defense in depth, in case future changes to logging were to
  inadvertently introduce a sensitive field.

\newpage

## 4. Testing and Results

### 4.1 Test suite overview

The project includes two layers of automated tests, run via `make
test`:

- **`tests/test_unit.c` — 45 checks.** Directly exercises the library
  functions in isolation: encryption/decryption round-trip correctness,
  rejection of a wrong key, detection of a tampered ciphertext,
  entry serialization/parsing round-trip (including the empty-vault
  case and rejection of malformed input), every `validate_field()` edge
  case (empty, over-length, containing a control character, and
  exact-boundary lengths), storage-layer access control (a `chmod 0640`
  vault is refused; a symlinked vault path is refused), rejection of a
  tampered vault, correctness of master-password rotation, and
  verification that `secure_unlock()` actually wipes its buffer.
- **`tests/test_cli.sh` — 27 checks.** A black-box integration suite
  that drives the actual compiled `pwman` binary end to end, exactly as
  a user would: `init` → `add` → `list` (confirming no password is ever
  printed) → `get` (confirming the password *is* printed when
  explicitly requested) → a wrong-master-password attempt (confirming
  rejection and that no vault content leaks) → a duplicate entry name
  (rejected) → an empty entry name (rejected) → an over-length entry
  name (rejected) → an entry name containing a raw control character
  (rejected) → `passwd` rotation → confirming the old password is
  rejected and the new one works afterwards → `remove` → confirming the
  removed entry no longer appears. It finishes by grepping the actual
  `pwman.log` produced during the run for the actual secret values used
  in that run and asserting none of them appear, and asserts the log
  file's permissions are exactly `0600`.

### 4.2 Results

```
$ make test
...
45/45 checks passed   (tests/test_unit)
27/27 checks passed   (tests/test_cli.sh)
```

Both suites pass in full, with zero skipped or expected-failing checks.
This was verified independently on two separate machines: the primary
development machine, and a clean Ubuntu virtual machine with only the
build dependencies listed in the Appendix installed, confirming the
build and test instructions work on a machine other than the one the
code was written on.

### 4.3 Manual security testing

In addition to the automated suite, the following were manually
verified during development, as they are easier to confirm by direct
observation than to assert purely through unit assertions:

- `ps aux` while `pwman` is prompting for or processing a master
  password shows no trace of it in the process's command line (it is
  never passed as a CLI argument).
- Attempting to `init` a vault at a path that is a dangling symlink is
  refused rather than silently creating the file at the symlink's
  target.
- Inspecting `pwman.log` after a full session (init, add, get, passwd,
  remove) by eye confirms it contains only event names, UTC timestamps,
  and the UID — never a password or derived key — corroborating the
  automated grep-based check in `tests/test_cli.sh`.

\newpage

## 5. Conclusion

This project set out to build a password manager whose security
properties are justified against a concrete, stated threat model rather
than assumed. Over the three checkpoints, the vault's cryptography
(Argon2id key derivation, XChaCha20-Poly1305 authenticated encryption,
atomic crash-safe writes) was implemented and has not needed to change
since Checkpoint 1; the remaining work was hardening everything around
that cryptographic core: locking and wiping secret-holding memory,
validating every field at the point of input instead of trusting it
downstream, logging security-relevant events in a way that is provably
free of secrets rather than merely believed to be, and enforcing
per-user access control on the vault file in application code instead
of relying solely on the filesystem.

The most valuable outcome of the project, beyond the working tool
itself, was the exercise of explicitly separating threats that *do*
apply to this specific design from ones that are commonly listed in
generic secure-coding checklists but do not apply here given how the
program is actually built — command injection and path traversal, in
particular (Section 3.2). Arguing *why* a standard threat does not
apply, and verifying that argument computationally (via `grep`) rather
than simply asserting it, was a more useful exercise than defending
against a threat that was never actually present.

The clearest limitation that remains, and is knowingly accepted rather
than overlooked, is the adversary model's final row (Section 3.3): a
co-resident attacker with arbitrary code execution as the same OS user
can still read the process's memory directly while it runs.
Mitigating that fully would require OS- or hardware-level secure
enclaves, which are out of scope for a semester project of this size —
the memory-hardening work done here (`mlock`, `memzero`,
`RLIMIT_CORE`) reduces the window and the residue of exposure, and is
presented as exactly that: a mitigation of degree, not a claim of
complete protection against every adversary.

\newpage

## 6. References

1. Denis, F. *libsodium documentation.* <https://doc.libsodium.org/>
   (accessed November 2026).
2. Bernstein, D. J., Lange, T., and Schwabe, P. "The security impact of
   a new cryptographic library." *LATINCRYPT 2012.*
3. Biryukov, A., Dinu, D., Khovratovich, D., and Josefsson, S.
   "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work
   Applications." RFC 9106, Internet Research Task Force (IRTF), 2021.
   <https://www.rfc-editor.org/rfc/rfc9106>
4. Nir, Y. and Langley, A. "ChaCha20 and Poly1305 for IETF Protocols."
   RFC 8439, Internet Engineering Task Force (IETF), 2018.
   <https://www.rfc-editor.org/rfc/rfc8439>
5. OWASP Foundation. "Password Storage Cheat Sheet."
   <https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html>
   (accessed November 2026).
6. OWASP Foundation. "Logging Cheat Sheet."
   <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>
   (accessed November 2026).
7. Grubbs, P., Lu, J., and Ristenpart, T. "Message Franking via
   Committing Authenticated Encryption." *CRYPTO 2017* — background on
   AEAD tamper-evidence properties referenced in Section 2.2.
8. The Open Group / IEEE. `open(2)`, `fstat(2)`, `rename(2)` manual
   pages — POSIX semantics underlying the `O_NOFOLLOW` access-control
   check (Section 2.4) and the atomic-write scheme (Section 2.2).

\newpage

## 7. Appendix: Build, Run, and Reproduction Instructions

### Build (tested on a clean Ubuntu/Debian machine)

```bash
sudo apt-get update
sudo apt-get install -y build-essential libsodium-dev
make
```

This produces a `pwman` binary in the project root.

### Run

```bash
./pwman init     # create a new vault, set the master password
./pwman add github
./pwman list
./pwman get github
./pwman remove github
./pwman passwd
```

The vault is stored as `vault.bin` in the current directory
(`0600` permissions). A structured, secret-free event log is written to
`pwman.log` (also `0600`) alongside it.

### Test

```bash
make test
```

Expected output: `45/45 checks passed` and `27/27 checks passed`.

### Clean

```bash
make clean
```

Removes build artifacts, the test binary, and any local `vault.bin` /
`pwman.log`.
