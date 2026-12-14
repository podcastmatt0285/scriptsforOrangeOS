# ssh-vault (Go)

The Go rewrite of `ssh-vault`, built in phases from the design doc. This
folder does not replace the bash `ssh-vault` yet: the store still ships the
bash script until the last phase.

## Phase 4: sealed links between clients (this version)

Two clients in the same session can send each other files over a sealed
link (`l` on the Doors screen). The host carries the link but can't read it.

- The host's person is asked once whether to carry the link, and sees only
  how many bytes pass.
- The two clients run their own key exchange (X25519 and ML-KEM-768) through
  the host. Each side also adds a fresh link seed (hole 1 for the link). The
  host's seed (hole 2) is left out, so the host holds no part of the keys.
- Both screens show five safety words. Compare them by voice or another
  app, not through the host. No file moves until both people say they match.
  If the host tried to sit in the middle, the words differ.
- Files then go over the link (`s`, the "sealed link" choice) with the same
  per-packet keys and key changes as the main door. Each file is still asked
  about on both clients.
- `u` closes a link and wipes its keys. A link also ends when either client
  leaves, the session closes, or the app locks.

## Phase 3: the three-hole door

Press `d` on the dashboard for **Doors**: two devices on the same network
link through the three-hole door, with no root and nothing kept after.

- The host opens a file transfer session (`o`). Its UDP gate answers
  nothing to anyone without a code.
- The host makes a one-time 20-character code per client (`a`) and sends it
  another way. The client joins (`j`) with the host's address, gate port and
  code. Both screens show three check words; the host lets the client in
  only if they match.
- Hole 1 is a per-session seed from each device, sealed under its Door 1
  passphrase. Hole 2 is the host's per-session seed, sealed the same way in
  its own Postgres (`vault_sessions`, deleted when the session closes).
  Hole 3 is a key chain that gives every packet its own key from both.
  Keys are replaced with a fresh key exchange every 8-32 MiB (random) or 2
  minutes.
- Files and folders move either way (`s`), and each one is asked about on
  both devices. The client can also open the host's command line (`h`), its
  Postgres (`g`) and push its key (`p`). Those use OpenSSH, inside the door,
  to the host's own sshd on 127.0.0.1 (port 22, or 8022 in Termux).
- A host needs its Postgres URI set in Settings. Nobody can control a host.
  Remote control of a client that agrees (phase 5, Door 3) comes next.

## Phase 2: Door 1

One passphrase (Argon2id) opens a sealed vault that holds every private
setting, key and log. Migrate my vault moves the bash version's files in;
new `.v512` files are sealed with their own passphrase. The TOTP gate is gone.

## Phase 1: classic mode

Same dashboard, keys, desks, wizards and files as bash v0.2.3, over plain
SSH with the TOTP gate and Vault 512 `.v512` files. It reads and writes the
same folders, so bash and Go can be used on the same device:

- `~/.config/ssh-vault/` (profile, host.conf, saved peers, pinned host keys, pgpass, keys)
- `~/.local/share/ssh-vault/` (logs, downloads, tunnel sockets)

## Build

Go 1.26 or newer. On Termux: `pkg install golang openssh`.

```
cd ssh-vault-go
CGO_ENABLED=0 go build -o ssh-vault ./cmd/ssh-vault
```

Run it the same way as the bash one (it checks `MANAGE_SCRIPTS_ACTIVE=1`):
`--dry-run`, `--status`, `--version`, `--help`.

It still uses the `ssh`, `scp` and `ssh-copy-id` programs. It no longer
needs `psql`, `openssl`, `gpg`, `base32` or `python3`.

## Tests

```
go test ./...
```

Screen snapshots for every desk at 64x22 and 84x26 live in
`internal/tui/testdata`; after a deliberate look change, refresh them with
`go test ./internal/tui -update`.

The Postgres tests run only against a throwaway database (its catalog
tables are emptied):

```
SSH_VAULT_TEST_PG=postgresql://postgres@127.0.0.1:5432/scratch go test ./internal/catalog ./internal/door ./internal/core
```
