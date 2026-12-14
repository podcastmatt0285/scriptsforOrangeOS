# ssh-vault (Go)

The Go rewrite of `ssh-vault`, built in phases from the design doc. From
1.0.0 the store ships this version in place of the old bash script.

## How it ships (1.0.1)

- Each release holds three programs and nothing else:
  `ssh-vault-termux-arm64` (Termux on a phone), `ssh-vault-linux-x86_64`
  (Intel and AMD PCs) and `ssh-vault-linux-arm64` (ARM Linux, such as an
  ARM Chromebook).
- `store.json` has `"binary_asset": "ssh-vault-{machine}"` and no
  `asset_name`. The store works out the machine type, downloads only the
  matching program and installs it as `ssh-vault`. Other machines get a
  plain message saying there is no build for them, and the catalog shows
  ssh-vault as unreleased there.
- The program carries the `CUSTOM_SCRIPT`, `# DESC:` and `# ARGS:` lines
  manage-scripts looks for (`ssh-vault --manifest` prints them), and
  manage-scripts reads them from compiled programs too. Its edit option
  says there is no script to edit instead of opening nano on the program.
- manage-scripts' own update check downloads the same matching program.
- 1.0.0 shipped a small bash launcher and kept its program in the store's
  `.bin/` folder under `linux-amd64` or `android-arm64` names. Installing,
  updating or removing ssh-vault now clears that folder.
- Pushing a tag such as `ssh-vault-v1.0.1` runs the store release workflow.
  It checks that the program reports the same version as the tag, runs
  `go vet` and the tests, builds the three programs, checks each carries
  the manage-scripts lines and uploads them.
- A store or manage-scripts from before this change finds no `asset_name`,
  so it shows ssh-vault as unreleased and leaves any installed copy alone
  until the device gets the new store and manage-scripts.
- The first start offers Migrate my vault, as in phase 2.

## Phase 6: hardening (this version)

Fuzz tests now cover every reader that takes bytes from another device or
from a file: the knock, the pairing messages, the session records and
tunnel frames, transfer offers and received items, the client-to-client key
exchange, remote control frames and requests, and both .v512 formats.

What they and a security review turned up, all fixed:

- A device sending a flood of bad channel requests could stall a session,
  and closing it then hung. Refusals are now queued, and closing gives up
  after 2 seconds.
- An archive downloaded from the vault could use a chain of links to write
  outside Downloads. Every write now goes through an `os.Root`.
- The gate remembered every address that sent a bad packet. It now forgets
  them after a minute (or after the 10-minute ignore) and tracks at most 4096.

## Phase 5: remote control, Door 3

A host can open a shell, a tmux session or single commands on a client, only
after that client's person says yes. Nobody can control a host.

- On the Doors screen the host presses `r` for a remote control session, then
  `a` to make a code. Pairing, the check code and the three holes work as for
  file transfer, and the code only opens remote control.
- Once joined, the client is asked "Let <host> control this device?" Nothing
  runs there until it says yes.
- The host then presses `h` for a shell, `t` for tmux (it keeps running after
  you leave) or `c` for one command. The client runs them itself in a
  terminal, with `SSH_VAULT_REMOTE=1` set. `Ctrl-]` brings the host back.
- While control is on, a red bar shows on every screen of the client. `!` on
  any screen ends it at once and stops everything the host opened.
- It also ends after 15 idle minutes or 8 hours (Settings on the client), and
  keys change every 60 seconds or 64 MiB.
- The client's security log gets each shell opened and ended and each
  command's text. Keystrokes inside a shell are not logged.
- A remote control session carries nothing else: no file transfers, no
  sealed links, no SSH to the host.

## Phase 4: sealed links between clients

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
  Remote control of a client that agrees is Door 3 (phase 5, above).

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

Each fuzz test runs its saved inputs with `go test`; to search for new ones,
run one at a time, for example:

```
go test ./internal/door -run '^$' -fuzz '^FuzzOpenKnock$' -fuzztime 60s
```

`FuzzTunnelRecords` runs two whole sessions per input, so it manages only a
few thousand inputs a minute.

The Postgres tests run only against a throwaway database (its catalog
tables are emptied):

```
SSH_VAULT_TEST_PG=postgresql://postgres@127.0.0.1:5432/scratch go test ./internal/catalog ./internal/door ./internal/core
```
