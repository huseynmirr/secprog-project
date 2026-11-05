# Checkpoint 2 — Progress Note

## What works

- `pwman init` — creates a new vault, refuses to overwrite an existing one.
- `pwman add <name>` — adds an entry (username, password, notes). Rejects
  duplicate names, empty names, and names containing tabs/newlines.
- `pwman get <name>` — unlocks the vault and prints one entry, including
  its password (this is the one place a password is ever shown — that's
  the point of the command).
- `pwman list` — prints entry **names only**, never passwords.
- `pwman remove <name>` — deletes an entry and re-saves the vault.
- `pwman passwd` — verifies the current master password, then rotates to
  a new one with a freshly generated salt, re-encrypting all entries.

## How it maps to the checkpoint requirements

| Requirement | Where |
|---|---|
| Basic vault storage working | `storage.c`: `vault_create`/`vault_open`/`vault_save`, atomic write (temp file + `fsync` + rename), file permissions forced to `0600` |
| Credentials encrypted at rest | `crypto.c`: Argon2id key derivation + XChaCha20-Poly1305 AEAD, exactly matching the scheme chosen in Checkpoint 1's DESIGN.md |
| Master password auth, vault unlocks only on success | `vault_open()` fails closed on an AEAD tag mismatch — a wrong password and a tampered file are indistinguishable to the caller on purpose |
| Never prints passwords in cleartext (except on request) | `cmd_list()` only prints names; `read_hidden_line()` disables terminal echo for every password prompt; the master password is never accepted as a CLI argument, only typed interactively |
| Build/run instructions on a clean machine | See README.md, verified by building from scratch in this session |
| Commit history showing incremental progress | Checkpoint 1 commits (design, diagram) + Checkpoint 2 commits (this code) |

## Known limitations (planned for Checkpoint 3)

- **Entry serialization** uses a simple tab/newline-delimited format rather
  than real JSON as described in DESIGN.md. Field values can't contain tabs
  or newlines (stripped at input time). The on-disk *encryption* format
  (header, salt, KDF params, nonce, ciphertext+tag) already matches the
  design exactly — only this inner serializer is a placeholder, so
  swapping in a real JSON (de)serializer later won't touch the crypto code.
- **Fixed-size buffers**: entries capped at 256, name/username/password/
  notes fields have fixed max lengths (see `include/common.h`). No dynamic
  allocation yet for entry data.
- **No `sodium_mlock`/`setrlimit(RLIMIT_CORE, 0)` yet** — DESIGN.md's
  "vault in memory" mitigations (swap-locking key material, disabling core
  dumps) aren't wired in yet; `sodium_memzero` is used throughout to wipe
  secrets after use, but the stronger memory protections are next.
- **Hidden input requires a real TTY.** If stdin isn't a terminal (piped or
  redirected input), `pwman` falls back to visible input with a warning
  rather than failing outright — this was needed for scripted testing and
  seems like reasonable behavior generally, but it's worth flagging as a
  deliberate trade-off.
- **No automated tests yet** — this checkpoint was verified by manual
  end-to-end runs (init → add → list → get → wrong-password rejection →
  passwd → remove). Checkpoint 3 should add a small test script.
