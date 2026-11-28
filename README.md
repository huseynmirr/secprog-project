# pwman — secure command-line password manager

A CLI password manager that stores entries in a single encrypted vault file,
unlocked by one master password. Built for the Secure Programming course
(ICS0022).

See [DESIGN.md](./DESIGN.md) for the architecture and threat model
(Checkpoint 1), [PROGRESS.md](./PROGRESS.md) for Checkpoint 2's progress
note, [REPORT.md](./REPORT.md) for the Checkpoint 3 draft report, and
[FINAL_REPORT.md](./FINAL_REPORT.md) / `FINAL_REPORT.pdf` for the final
submission's full report (Introduction, Implementation, Security
Analysis, Testing and Results, Conclusion, References). See
[PRESENTATION_NOTES.md](./PRESENTATION_NOTES.md) for the final
presentation plan and live-demo script.

## Commands

- `pwman init` — create a new vault and set the master password
- `pwman add <name>` — add an entry (prompts for username, password, notes)
- `pwman get <name>` — decrypt the vault and print one entry, including its password
- `pwman list` — list entry names only (never prints passwords)
- `pwman remove <name>` — delete an entry
- `pwman passwd` — change the master password and re-encrypt the vault

## Build (tested on a clean Ubuntu/Debian machine)

```bash
sudo apt-get update
sudo apt-get install -y build-essential libsodium-dev
make
```

This produces a `pwman` binary in the project root.

## Run

```bash
./pwman init
# prompts for a new master password (typed, hidden from the terminal)

./pwman add github
# prompts for the master password, then username/password/notes for the entry

./pwman list
# prompts for the master password, then prints entry names only

./pwman get github
# prompts for the master password, then prints that one entry in full

./pwman remove github
./pwman passwd
```

The vault is stored as `vault.bin` in the current directory, created with
`0600` permissions (owner read/write only). A structured event log is
written to `pwman.log` (also `0600`) alongside it — see REPORT.md,
Section 2.3, for what is and isn't logged.

## Tests

```bash
make test
```

Builds and runs the unit test suite (`tests/test_unit.c` — encryption/
decryption correctness, tamper detection, authentication failure paths,
input-validation edge cases) and the CLI integration suite
(`tests/test_cli.sh` — exercises the real `pwman` binary end to end,
including an automated check that no secret ever appears in the log
file). Expect `45/45` and `27/27` checks passing.

## Clean

```bash
make clean
```

Removes build artifacts, the test binary, and any local `vault.bin` /
`pwman.log`.

## Status

- Checkpoint 1: architecture + threat model — done (DESIGN.md)
- Checkpoint 2: core requirements implemented — done (see PROGRESS.md)
- Checkpoint 3: near-final state — done (see REPORT.md): secure memory
  handling, full input validation, structured logging, per-user access
  control, and a passing automated test suite
- Final submission: done (see FINAL_REPORT.md / FINAL_REPORT.pdf) —
  thesis-formatted final report with references, test results, and a
  final security analysis; see PRESENTATION_NOTES.md for the final
  presentation plan
