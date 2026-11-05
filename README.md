# pwman — secure command-line password manager

A CLI password manager that stores entries in a single encrypted vault file,
unlocked by one master password. Built for the Secure Programming course
(ICS0022).

See [DESIGN.md](./DESIGN.md) for the architecture and threat model
(Checkpoint 1), and [PROGRESS.md](./PROGRESS.md) for what's implemented so
far and known limitations (Checkpoint 2).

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
`0600` permissions (owner read/write only).

## Clean

```bash
make clean
```

Removes build artifacts and any local `vault.bin`.

## Status

- Checkpoint 1: architecture + threat model — done (DESIGN.md)
- Checkpoint 2: core requirements implemented — done (see PROGRESS.md)
- Checkpoint 3: not started
