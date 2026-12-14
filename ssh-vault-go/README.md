# ssh-vault (Go)

The Go rewrite of `ssh-vault`, built in phases from the design doc. This
folder does not replace the bash `ssh-vault` yet: the store still ships the
bash script until the last phase.

## Phase 1: classic mode (this version)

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
SSH_VAULT_TEST_PG=postgresql://postgres@127.0.0.1:5432/scratch go test ./internal/catalog
```
