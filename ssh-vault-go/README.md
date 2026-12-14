# ssh-vault

> **A locked, full-screen terminal dashboard for moving files and working between your own devices.**
>
> `ssh-vault` opens behind one passphrase. Inside, it gives you a classic SSH dashboard (Postgres tunnel, key push, host catalog, remote shell) and **Doors**: short-lived sessions between devices on the same network that go through a silent gate and a three-hole door, change their keys as data flows, and keep nothing once they close.

This README is written in layers. Read as far as you need:

1. [What it is and quick start](#1-what-it-is-and-quick-start): install it and open it for the first time.
2. [Everyday use](#2-everyday-use): every key, desk and Door.
3. [Security model](#3-security-model): what protects what, and the honest limits.
4. [Internals for developers](#4-internals-for-developers): code layout, build, tests, releases and migration.

---

## 1. What it is and quick start

### At a glance

| Part | What it does |
| --- | --- |
| **Door 1** | One passphrase opens a sealed vault that holds every private setting, key, password and log. Nothing private is readable while ssh-vault is locked. |
| **Doors** (`d`) | Sessions between devices on the same network: file and folder transfers in both directions, sealed links between clients, and remote control of a client that agrees. |
| **Classic desks** (`1`-`4`) | The dashboard from the bash version: a Postgres tunnel over SSH, SSH key push, a host catalog with downloads and streaming, remote shell and tmux, a security desk and settings. |
| **`.v512` files** (`k`) | Files sealed with a passphrase you choose, safe to pass around by any route. |

ssh-vault is one Go program with no libraries to install. It is released for three kinds of machine:

| Release file | Runs on |
| --- | --- |
| `ssh-vault-termux-arm64` | Termux on an Android phone or tablet |
| `ssh-vault-linux-x86_64` | Linux on Intel or AMD PCs |
| `ssh-vault-linux-arm64` | ARM Linux, such as an ARM Chromebook or a 64-bit Raspberry Pi system |

> **Tested so far:** the whole program has been tested on one Linux machine, with both ends of every Door on that same machine (loopback), with tmux and Postgres 16. It has **not yet been tried** on Termux, on a real phone, between two real devices over Wi-Fi, on the ARM builds, through a real `sshd` inside a Door, with shells other than bash, or with tmux on Termux. Treat those as untested until they have been.

### What you need

| Need | Why | Termux | Debian / Ubuntu |
| --- | --- | --- | --- |
| `manage-scripts` and the OrangeOS store | installs and launches ssh-vault | see the main [README](../README.md#for-termux) | see the main [README](../README.md#install-from-a-deb-release) |
| OpenSSH client (`ssh`, `scp`, `ssh-copy-id`) | the classic desks, and the shell, Postgres and key push inside a Door | `pkg install openssh` | `sudo apt install openssh-client` |
| OpenSSH server (`sshd`) | only on a device other devices log in to | `pkg install openssh`, then `sshd` | `sudo apt install openssh-server` |
| PostgreSQL | only on a host: the host catalog, and hole 2 of every Door it hosts | `pkg install postgresql` | `sudo apt install postgresql` |
| `tmux` | only for tmux sessions | `pkg install tmux` | `sudo apt install tmux` |
| `mpv`, `ffplay` or `vlc` | only for Stream Media | any one | any one |

No root is needed for anything in Doors. `psql`, `openssl`, `gpg`, `base32` and `python3`, which the bash version used, are no longer needed (`gpg` only to open one old kind of bash `.v512` file, see [Migration](#migration-from-the-bash-version-02x)).

### Install

1. Install `manage-scripts`, which brings the store with it. On Termux, use the one-line install in the main [README](../README.md#for-termux).
2. Run `manage-scripts`, choose **store**, move to **ssh-vault** and press **Enter** to download and install it.
3. The store works out your kind of machine, downloads only the matching program and installs it as `ssh-vault`. A machine that isn't one of the three above gets a message that there is no build for it.
4. ssh-vault now shows in the `manage-scripts` dashboard. Start it from there.

ssh-vault only runs when `manage-scripts` starts it (it checks `MANAGE_SCRIPTS_ACTIVE=1`). The exceptions are `ssh-vault v512 …` and `ssh-vault --manifest`, which run anywhere.

### First run

1. **Choose your Door 1 passphrase** (at least 8 characters), then type it again. This passphrase seals everything private on this device. **There is no way to recover it**: if you forget it, the vault can't be opened and you start again.
2. If ssh-vault finds files from the bash version, it asks first:
   - `m` **Migrate my vault** moves them into the new sealed vault (see [Migration](#migration-from-the-bash-version-02x)).
   - `n` **Start fresh** leaves the old files where they are.
3. The dashboard opens. Press `?` on any screen for a plain-language help page.

Each time after that, ssh-vault asks for the passphrase. A wrong one makes you wait (1 second, doubling up to 30), and 5 wrong in a row lock Door 1 for 15 minutes, even across restarts. `q` locks and quits. ssh-vault also locks by itself after 15 idle minutes (change this in Settings).

### Command-line options

```text
ssh-vault --dry-run    (-n)  show what would happen, change nothing
ssh-vault --status     (-s)  print operator, Door 1 state, SSH key, crypto and alerts, then exit
ssh-vault --version    (-v)
ssh-vault --help       (-h)
ssh-vault v512 seal <file>   seal a file to <file>.v512 with a passphrase
ssh-vault v512 open <file>   open a .v512 file (never overwrites an existing file)
```

`manage-scripts` offers `--dry-run` and `--status` in its run-options screen.

---

## 2. Everyday use

Two words used everywhere below:

- **Host**: the device that offers the session. It has the files, Postgres and `sshd`.
- **Client**: a device that joins a host.

The smallest window ssh-vault draws in is 64 columns by 22 rows. If boxes look broken, switch **Glyphs** to ASCII in Settings.

### The main dashboard

| Key | Does |
| --- | --- |
| `c` | Connect to a host (classic SSH tunnel to its Postgres) |
| `p` | Push this device's SSH key to a host (once per host) |
| `k` | `.v512` files: seal, open, re-seal old ones |
| `d` | **Doors**: sessions on this network |
| `1` `2` `3` `4` | Data, Remote, Security and Settings desks (or arrow keys and Enter) |
| `?` | Help for this screen |
| `q` | Lock and quit |

### Doors: sessions on this network

Doors is the heart of ssh-vault. A Door session links a host and its clients through the three-hole door described in [section 3](#3-security-model). Every session is **for this run only**: there is no lasting pairing. A session ends when the host closes it or a client leaves, when either app locks or quits, or when a device's network changes. Its keys are wiped then.

Both devices must be on the **same local network**. There is no relay yet, so devices in different places can't reach each other.

#### Keys on the Doors screen

| Key | Where | Does |
| --- | --- | --- |
| `o` | host | Open a **file transfer** session |
| `r` | host | Open a **remote control** session |
| `a` | host | Add a client: make its one-time code |
| `j` | client | Join: type the host's `address:port` (or a saved host's number), then paste the code |
| `s` | both | Send a file or folder (not in a remote control session) |
| `d` | host | Drop a client |
| `l` | client | Open a sealed link to another client |
| `u` | client | Close a sealed link |
| `h` | client, file transfer | The host's command line, through OpenSSH inside the Door |
| `g` | client, file transfer | The host's Postgres, through the Door |
| `p` | client, file transfer | Push this device's SSH key to the host, through the Door |
| `h` `t` `c` | host, remote control | A shell, a tmux session, or one command on the client |
| `x` | both | Close the session (host) or leave it (client). Every key in it is wiped |
| `b` / `?` | both | Back / help |

#### Pairing a client

1. **Host:** press `o` (file transfer) or `r` (remote control). The screen shows this device's address and gate port. A host needs its own Postgres URI set first (Settings → *Configure Default Local Postgres URI*), because hole 2 lives there.
2. **Host:** press `a`. ssh-vault makes a **20-character one-time code** for one client, shown in groups like `7KQ2-9XWM-4TPA-HC3R-YB6N`. It works for 5 minutes by default (1 to 15, in Settings) and only once.
3. **Send the code another way**, for example in a message or by reading it out. Each client gets its own code.
4. **Client:** press `j`, type the host's `address:port`, and paste the code. Case, dashes and spaces don't matter, and `O`, `I` and `L` are read as `0`, `1` and `1`.
5. **Both screens show three check words.** The host presses `y` only if the client's screen shows the same three words. No answer in 3 minutes counts as no.

The code also fixes what the session is for: a code made in a file transfer session can't open remote control, and the other way round.

#### Sending files and folders (Door 2)

- Press `s` on either side and choose what to send. Files and folders go both ways.
- **Every item is asked about on both devices.** Each side sees whether it is a file or a folder, its size and file count, and presses `y` to allow or `n` to refuse. No answer in 3 minutes counts as no.
- Links and special files inside a folder are skipped. A folder can hold up to 200,000 files.
- The whole item is checked with SHA-512 when it arrives. Received items go to `~/.local/share/ssh-vault/downloads` and never overwrite anything: a name already taken gets ` (2)` added.

#### Sealed links between clients

Two clients in the same session can send each other files so that **the host carries them but can't read them**.

1. A client presses `l` and picks the other client.
2. The host's person is asked once whether to carry the link. From then on the host sees only how many bytes pass.
3. Both clients see **five safety words**. Compare them by voice or another app, **not through the host**, and press `y` only if all five match. If the host tried to sit in the middle, the words would differ.
4. No file moves until both people have pressed `y`. Then `s` offers the sealed link as a destination, and each file is still asked about on both clients.

A client can hold up to 8 links. `u` closes one. A link also ends when either client leaves, the session closes or either app locks.

#### Remote control (Door 3)

A host can work on a client's command line **only after that client's person says yes**. Nobody can control a host.

1. **Host:** `r` opens a remote control session, `a` makes a code, and the client joins as above.
2. **Client:** the screen asks *"Let \<host\> control this device?"* Nothing runs until it says yes (no answer in 3 minutes counts as no).
3. **Host:** `h` opens a shell, `t` a tmux session (it keeps running after you leave; tmux must be installed on the client), and `c` runs one command. `Ctrl-]` brings you back from a shell.
4. **Client, while control is on:**
   - a red bar shows on every screen;
   - `!` on any screen ends control at once and stops everything the host opened;
   - each shell opened and ended, and each command's text, goes in the security log (keystrokes inside a shell are not logged);
   - control ends by itself after 15 idle minutes or 8 hours in all (change both in the client's Settings → Door Sessions).

The shell runs as the client's own user, in a terminal ssh-vault opens itself, with `SSH_VAULT_REMOTE=1` set. No `sshd` and no root are needed on the client. A remote control session carries nothing else: no file transfers, no sealed links and no SSH. While the host works, the client's idle lock counts it as activity.

### The classic desks

These work as in bash v0.2.3, over plain SSH, now behind Door 1. They connect to the host's own `sshd` across the network, outside any Door.

#### 1 · Data Transfer & Hosting

| Item | Does |
| --- | --- |
| Connect | Opens an SSH tunnel from `127.0.0.1:15432` here to the host's Postgres (same as `c`). The top bar then shows DB: ONLINE |
| Push Key | One-time setup per host: sends this device's Ed25519 key with `ssh-copy-id` (same as `p`) |
| .v512 Files | Same as `k` |
| Host & Publish | Run **on the host**: adds a file, folder or media item to the catalog other devices can download from, sealed as `.v512` if you choose |
| Browse Catalog | Lists the host's catalog. Type an item's number to download it with `scp` through the tunnel |
| Stream Media | Plays audio or video from the host (needs `mpv`, `ffplay` or `vlc`; `.v512` items can't be streamed) |
| Close Tunnel | Disconnects |

#### 2 · Remote Control

Remote Shell, a tmux session, Single Command, a request-and-approve queue (used only when the host turned on the **Approval Gate** in Settings), and **Emergency Revoke**, which cuts every tunnel and remote session at once. These log in to the host over SSH and are separate from Door 3.

#### 3 · Security Desk

| Item | Does |
| --- | --- |
| Port Inspector | What is listening. `c` closes ssh-vault's tunnels, `k` stops a process by PID |
| Saved Hosts | Hosts you have connected to, their pinned keys, and your own key |
| Traffic Gauge | Live network speed (`q` stops it) |
| Postgres Health | Whether the host's database answers |
| Device Telemetry | CPU, memory and uptime |
| .v512 Files / Re-seal Old | See [`.v512` files](#v512-files) |
| Re-sign / Ban / Report / Logs | Make a new SSH key, block an IP address, write an incident report, read the security log |

The alerts count on the dashboard rises when Postgres listens on every network address (`0.0.0.0`), when more than 15 half-open connections are seen, or when an SSH agent that isn't yours is found.

**Ban** uses `sudo ufw`, then `iptables`. If neither works, the address is only written to a local list, and nothing enforces that list (see [Honest limits](#honest-limits)).

#### 4 · Settings & Profile

| Item | Range / notes |
| --- | --- |
| Theme | orangeos, cyan, matrix, crimson |
| Glyphs | Nerd Font symbols or plain ASCII |
| Username / Device, Bio / Avatar | Shown on screen and on new keys |
| Change Door 1 Passphrase | Re-seals the vault and logs under the new one |
| Approval Gate | Host only: classic remote clients must ask first |
| Tunnel Postgres role, database, password | What `c` uses on the host |
| Configure Default Local Postgres URI | This device's own Postgres. Needed to host a Door |
| Idle Lock | 1 to 1440 minutes, or never (default 15) |
| Door Sessions | See below. Can't be changed while a session is open |

Door Sessions settings:

| Setting | Range | Default |
| --- | --- | --- |
| Gate UDP port | 1024-65535 | picked at random from 20000-59999 the first time |
| Code life (minutes) | 1-15 | 5 |
| New keys after at least / at most (MiB) | 1-1024 | 8 / 32 |
| This device's `sshd` port | | 22 (8022 on Termux) |
| Remote control: new keys every (seconds) | 15-600 | 60 |
| Remote control: idle limit (minutes) | 1-1440 | 15 |
| Remote control: total limit (minutes) | 1-1440 | 480 |

### `.v512` files

A `.v512` file is sealed with **its own passphrase** (at least 8 characters), chosen when you seal it. There is no key to pair: tell the other person the passphrase some other way than the file itself.

- `k` then `s` seals a file, `o` opens one, `r` re-seals old bash-version files.
- From the shell: `ssh-vault v512 seal <file>` and `ssh-vault v512 open <file>`.
- Opening never overwrites an existing file.
- Old bash-version `.v512` files open only on a device that ran **Migrate my vault**, because they were sealed with that device's old keys. **Re-seal Old** turns them into new passphrase-sealed files and keeps a `.old` copy, which it offers to delete.

### Where things are kept

| Path | Holds |
| --- | --- |
| `~/.config/ssh-vault/vault.v1` | The sealed vault: settings, saved hosts, SSH key, Postgres passwords, old keys |
| `~/.config/ssh-vault/profile.json` | **Not sealed**: name, device, theme, glyphs, SSH key fingerprint (shown before unlock) |
| `~/.config/ssh-vault/lockout.json` | The wrong-passphrase count, so the lockout survives restarts |
| `~/.config/ssh-vault/known_hosts` | ssh-vault's own pinned host keys |
| `~/.config/ssh-vault/blocked_ips.conf` | The local ban list |
| `~/.local/share/ssh-vault/security.sealed.log`, `incident_reports.sealed.log` | Logs, each line sealed |
| `~/.local/share/ssh-vault/downloads/` | Received files |
| `~/.local/share/ssh-vault/run/` | Working files while unlocked; wiped on every lock |

Both folders follow `XDG_CONFIG_HOME` and `XDG_DATA_HOME`. Folders are created readable only by you (700), and files too (600).

---

## 3. Security model

### The layers, from the outside in

```text
 Door 1   passphrase ───▶ unlocks the vault on this device
   │
 Gate     silent UDP port ───▶ answers only a valid 512-byte knock
   │
 QUIC     TLS 1.3 carrier, certificates checked inside the pairing
   │
 3 holes  hole 1 + hole 2 + hole 3 ───▶ a new key for every record
   │
 OpenSSH  the shell, Postgres and key push still run as SSH inside
```

### Door 1: the passphrase and the vault

- The passphrase is stretched with **Argon2id** (3 passes, 64 MiB, 4 threads, 16-byte random salt) into the vault key.
- The vault is sealed with **XChaCha20-Poly1305**, so any change to the file is detected.
- Separate keys for the security log, the incident log and for sealing Door seeds in memory are derived from the vault key with HKDF-SHA512.
- Wrong passphrases are slowed down (1 s doubling to 30 s), and 5 in a row lock Door 1 for 15 minutes, counted on disk.
- Locking (with `q` or the idle timer) wipes the key from memory, closes the classic tunnel, ends any Door session and empties the `run/` folder.
- The TOTP gate of the bash version is gone. Only the passphrase opens ssh-vault.

### The silent gate

The host listens on one UDP port, which needs no root. Until a device sends a **valid knock**, the gate drops every packet without a reply, so a scanner learns nothing.

- A knock is exactly 512 bytes: a random nonce and the first message of a **Noise NNpsk0** handshake (X25519, ChaChaPoly, SHA-512). Its pre-shared key is the 20-character code stretched with Argon2id. Without the code, a knock can't be made or read. The top bit of the public key is randomized, so a knock looks like random data.
- Only an address that sent a valid knock gets through to QUIC. A code is used up by its first valid knock.
- An address that sends more than 20 bad packets in a minute is ignored for 10 minutes. The gate remembers at most 4,096 addresses, for a minute each.

### Pairing and the three check words

1. The knock and the host's answer complete the Noise handshake. The answer also carries an **ML-KEM-768** key, so the pairing mixes a classical (X25519) and a post-quantum secret.
2. The two devices open QUIC with fresh, self-signed certificates whose fingerprints were exchanged inside Noise, so only the paired devices are accepted.
3. The client sends the ML-KEM ciphertext, and both swap their hole-1 seeds, sealed under the pairing keys. Both screens show **three check words** made from everything exchanged.
4. Only when the host's person presses `y` does the host send hole 2.

### The three holes

Every seed is 512 bits, made fresh for this session and wiped when it ends. No seed outlives its session.

| Hole | What it is | Where it lives during the session |
| --- | --- | --- |
| **1** | Each device's own per-session seed | In memory, sealed under that device's Door 1 key |
| **2** | The host's per-session seed | In the host's Postgres (`vault_sessions`), sealed under the host's Door 1 key. The row is deleted when the session closes |
| **3** | A key chain in the style of Bitcoin's BIP32: for each record, HMAC-SHA512 of the chain code gives a 256-bit packet key and the next chain code | Worked out record by record from holes 1 and 2 and the session secrets |

Each record on the wire carries a **16-byte proof** (HMAC-SHA256 under that record's key), checked **before** anything is decrypted, and then the data sealed with **ChaCha20-Poly1305**. One bad record ends the session. Records hold at most 16 KiB.

The seeds are read again, and must still be there, at every key change. If the vault is locked or the hole-2 row is gone, the session ends.

### Keys that keep changing

The host starts a fresh key exchange (X25519 plus ML-KEM-768) and mixes it into the chain together with all three holes. Old keys are discarded.

| Session | New keys every |
| --- | --- |
| File transfer | a random amount between 8 and 32 MiB, or 2 minutes |
| Remote control | 60 seconds or 64 MiB |
| Sealed link between clients | as for file transfer, led by the client that opened the link |

If the other side doesn't answer a key change within 30 seconds, the session ends.

### Sealed links between clients

The two clients run their own commit-then-reveal key exchange (X25519 and ML-KEM-768) through the host, and each adds a fresh link seed. The host's hole 2 is left out, so the host holds no part of the link's keys. The five safety words (40 bits) show whether anyone sat in the middle.

### OpenSSH inside

On a file transfer client, `h`, `g` and `p` run real OpenSSH through the Door to the host's own `sshd` at `127.0.0.1`. SSH's own encryption is then one more layer inside the three holes, with its own host-key check.

### Classic SSH settings

The classic desks use strict SSH options: ChaCha20-Poly1305 or AES-256-GCM, HMAC-SHA2-512-ETM, Curve25519 and sntrup761 key exchange, Ed25519 or RSA-SHA2-512 host keys, ssh-vault's own `known_hosts` with a question on new hosts, no agent or X11 forwarding, only ssh-vault's key, and new SSH keys every 256 MiB or hour.

### What this protects against

- **Someone on your network scanning ports**: the gate port answers nothing.
- **Someone listening to the traffic**: they see QUIC carrying records sealed with keys that change every few MiB or minutes.
- **Guessing the code**: 100 bits, one use, minutes long, and slowed by Argon2id.
- **Someone posing as the client**: the host sees three check words and lets in only the person whose screen matches.
- **A host reading client-to-client files**: sealed links plus the five safety words.
- **A stolen, locked device**: everything private is sealed under the Door 1 passphrase.
- **A key found later**: each key covers only a short stretch of one session, and all of them are gone when it ends.

### Honest limits

- **Untested on real devices.** See the list near the top. Everything so far ran on one Linux machine.
- **No outside audit.** The protocol is ssh-vault's own design, built from standard parts (Noise, ML-KEM-768, ChaCha20-Poly1305, HKDF, HMAC-SHA512, Argon2id). It has had an internal review and fuzz testing, not an independent audit.
- **No password-authenticated key exchange.** Go has no reviewed PAKE, so the code, stretched with Argon2id, is the Noise pre-shared key. Someone who records a knock can try codes offline, at Argon2id speed, against a 100-bit space.
- **The knock looks random but isn't proven indistinguishable from random** (there is no Elligator encoding; the key's top bit is randomized instead).
- **The code travels by your second channel.** Anyone who reads it before your client uses it can try to pair in its place. The three check words are the defence: compare them with the person you expect.
- **An unlocked device is trusted.** Malware on a device while ssh-vault is open can see what you see.
- **Remote control is a real shell** with the client user's own rights. Say yes only to a host you trust, and remember `!`.
- **Local network only.** No relay and no hole punching. The gate listens on every network address of the host.
- **A session is tied to the address it paired from** and ends if the network changes. Locking, including the idle lock, ends sessions, even in the middle of a transfer.
- **Only the host starts key changes**, and all channels share one QUIC stream.
- **Hole 2 in Postgres:** `vault_sessions` is an ordinary table. The row is deleted and the table vacuumed at close, but Postgres' write-ahead log and any backups can still hold the **sealed** seed for a while.
- **Postgres is needed on every host**, including Termux.
- **`sshd` is not locked down for you.** For OpenSSH to be reachable only through a Door, set `ListenAddress 127.0.0.1` in the host's `sshd_config` yourself. The classic desks then can't reach that host from other devices, because they connect to `sshd` directly.
- **The local ban list is not enforced** by ssh-vault or the gate. Only `ufw` or `iptables` bans block anything.
- **The classic Approval Gate** depends on the host's Postgres queue.
- **The migration backup is not encrypted** (see below).

---

## 4. Internals for developers

### Code layout

Go 1.26 module `github.com/podcastmatt0285/scriptsForOrangeOS/ssh-vault-go`.

| Package | Role |
| --- | --- |
| `cmd/ssh-vault` | Entry point: flags, the `manage-scripts` check, `--manifest`, `v512 seal/open` |
| `internal/tui` | Bubble Tea screens: Door 1, desks, wizards, Doors, remote control, help, snapshots |
| `internal/core` | App state (`Env`): unlock, lock, settings, Door sessions (`door.go`), remote control (`control.go`), migration (`migrate.go`) |
| `internal/door` | The gate, knock and pairing (`code.go`, `pairing.go`, `host.go`, `join.go`), records and holes (`records.go`), the channel mux and key changes (`tunnel.go`), transfers, SSH forwarding (`sshfwd.go`), hole-2 storage (`pgstore.go`), sealed links (`peer.go`), word lists |
| `internal/rc` | Remote control: the pty server on the client and the controller on the host |
| `internal/vault` | Door 1 vault and the public profile |
| `internal/v512` | `.v512` format 2 (`v2.go`) and reading the bash format 1 (`v512.go`) |
| `internal/catalog` | Postgres catalog: `vault_users`, `hosted_items`, `remote_requests`, `audit_log` |
| `internal/sshx` | Hardened `ssh` and `scp` command lines and the ControlMaster tunnel |
| `internal/seclog` | Sealed, line-by-line logs |
| `internal/config`, `paths`, `theme`, `canvas`, `telemetry` | Settings, file locations, colors, drawing, device stats |

Libraries: Bubble Tea, `creack/pty`, `flynn/noise`, `jackc/pgx` v5, `quic-go`, `golang.org/x/crypto` and `golang.org/x/term`. ML-KEM comes from Go's own `crypto/mlkem`.

### Wire details

| Item | Value |
| --- | --- |
| Code | 20 Crockford base32 characters (100 bits) |
| Code key | Argon2id(code, `ssh-vault knock v1`, t=2, 64 MiB, 4 threads) |
| Knock | 512 bytes: 16-byte nonce + Noise NNpsk0 message 1, carrying the client's QUIC certificate fingerprint |
| Host answer | Noise message 2: mode, session ID, host certificate fingerprint, ML-KEM-768 key, names. A repeated knock gets the same answer again |
| QUIC | TLS 1.3, ALPN `ssh-vault/1`; handshake idle 10 s, max idle 45 s, keep-alive 10 s |
| Pairing secret | HKDF-SHA512, `ssh-vault pairing v1` |
| Check words | 3 words from Argon2id over the transcript, 256-word list |
| Root chains | HKDF over the Noise secret, KEM secret and all holes (`ssh-vault root v1\|mode\|sid\|client`), then HMAC-SHA512 into `c2h` and `h2c` |
| Hole 3 step | HMAC-SHA512(chain code, `ssh-vault hole3 v1` ‖ i) → 256-bit packet key + next chain code |
| Record | length (2) ‖ HMAC-SHA256 proof (16) ‖ ChaCha20-Poly1305 ciphertext; 16 KiB max |
| Mux | One QUIC stream, up to 64 channels, a window of 64 records each; keep-alive every 15 s |
| Approval waits | 3 minutes everywhere; no answer is no |
| Safety words | 5 words (40 bits), Argon2id |

`.v512` format 2: magic `SSHV512\x02`, Argon2id (3 passes, 64 MiB, 4 threads) with a 16-byte salt, then XChaCha20-Poly1305 in 64 KiB chunks using the STREAM construction (15-byte nonce prefix ‖ chunk index ‖ last-chunk flag), with the header as associated data.

Vault file: magic `SSHVAULT1\n`, Argon2id as above, XChaCha20-Poly1305 over JSON.

### Build

Go 1.26 or newer. On Termux: `pkg install golang openssh`.

```bash
cd ssh-vault-go
CGO_ENABLED=0 go build -o ssh-vault ./cmd/ssh-vault
```

Run it through `manage-scripts`, or set `MANAGE_SCRIPTS_ACTIVE=1` yourself when trying a local build.

### Tests

```bash
go test ./...
```

- Screen snapshots for every desk, at 64x22 and 84x26, live in `internal/tui/testdata`. After a deliberate change in how a screen looks, refresh them with `go test ./internal/tui -update`.
- Fuzz tests cover everything that reads bytes from another device or a file: the knock, pairing messages, records and tunnel frames, transfer offers and received items, the client-to-client exchange, remote control frames and both `.v512` formats. Their saved inputs run with `go test`. To search for new ones, run one at a time:

  ```bash
  go test ./internal/door -run '^$' -fuzz '^FuzzOpenKnock$' -fuzztime 60s
  ```

  `FuzzTunnelRecords` runs two whole sessions per input, so it manages only a few thousand inputs a minute.
- Postgres tests run only against a **throwaway** database, because they empty its tables:

  ```bash
  SSH_VAULT_TEST_PG=postgresql://postgres@127.0.0.1:5432/scratch go test ./internal/catalog ./internal/door ./internal/core
  ```

### Releases and how the store picks a build

- Pushing a tag such as `ssh-vault-v1.0.1` runs `.github/workflows/store-release.yml`. It checks that `ssh-vault --version` matches the tag, runs `go vet` and the tests, and builds three static programs (`CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"`):

  | GOOS/GOARCH | Release file |
  | --- | --- |
  | `android/arm64` | `ssh-vault-termux-arm64` |
  | `linux/amd64` | `ssh-vault-linux-x86_64` |
  | `linux/arm64` | `ssh-vault-linux-arm64` |

  It checks each one carries the `# CUSTOM_SCRIPT` line, uploads them, and leaves GitHub's "latest" mark on the OrangeOS package release.
- `store.json` lists ssh-vault with `"tag_prefix": "ssh-vault-v"` and `"binary_asset": "ssh-vault-{machine}"`.
- The store's `machine_type` gives `termux-arm64` on an arm64 device in Termux (`TERMUX_VERSION` set, `uname -o` is Android, or `PREFIX` contains `com.termux`), `linux-x86_64` on x86_64 or amd64, and `linux-arm64` on aarch64, arm64 or armv8. It downloads that one file and installs it as `ssh-vault` in `~/.local/share/manage-scripts/store/`. Installing, updating or removing also clears the `.bin/` folder that 1.0.0 used.
- The program carries its own `manage-scripts` lines (`ssh-vault --manifest` prints them), so `manage-scripts` finds and describes it like a script and starts it with `MANAGE_SCRIPTS_ACTIVE=1`.
- A store or `manage-scripts` from before 1.0.1 looks for `asset_name`, finds none, and shows ssh-vault as unreleased until the device gets the newer OrangeOS package.

### Migration from the bash version (0.2.x)

**Migrate my vault**, offered on the first run when bash files are found:

- Reads the bash `profile.conf`, `host.conf`, `saved_peers.db`, `pgpass`, `keys/` (the old `.v512` key epochs and `id_ed25519`), `security.log` and `incident_reports.log`, and seals them all into the new vault and logs.
- Moves the old files to `~/.config/ssh-vault.bash-backup` and `~/.local/share/ssh-vault.bash-backup`.
- **The config backup holds the old keys unencrypted.** Once you are happy everything came across, delete `~/.config/ssh-vault.bash-backup` yourself. The app reminds you.
- If the old TOTP secret is there, `y` shreds it and `n` keeps it in the backup.
- `known_hosts` and `blocked_ips.conf` stay where they are. Old pairings are not carried over, because Doors keep no pairings.
- Old `.v512` files open only on a migrated device, which keeps the old keys inside its vault for that. Re-seal them with **Re-seal Old** to free them from those keys. Old files sealed through `gpg` need the `gpg` program to open.

Known wording bug: the migration screen says "Remove SSH-Vault from your authenticator app" even when there was no TOTP secret to remove.

### Build history

| Phase | What it added |
| --- | --- |
| 1 | Classic mode: the bash v0.2.3 dashboard, desks and files, in Go |
| 2 | Door 1 passphrase and vault, `.v512` format 2, Migrate my vault; TOTP removed |
| 3 | Doors: the silent gate, pairing with check words, the three holes, transfers both ways, SSH inside the Door |
| 4 | Sealed links between clients, with safety words |
| 5 | Door 3: remote control of a client that agrees |
| 6 | Fuzz tests and fixes: queued refusals with a 2-second close, archive extraction confined to Downloads, a bounded gate memory |
| 1.0.0 | Released through the store in place of the bash script |
| 1.0.1 | Three named builds, picked by the store; no launcher |

---

**Locked by default. Nothing kept after a session. Built for your own devices.**
