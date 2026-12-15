# ssh-vault

> **Send files between your own devices, lock files with a passphrase, and help someone on their device, all privately.**
>
> ssh-vault is a full-screen program that runs in a terminal (the text window on Linux, or the Termux app on Android). It opens behind one passphrase. Everything it sends between devices is encrypted, and nothing about a session is kept once it ends.

This guide is written in layers. Read as far as you need:

1. [Start here](#1-start-here): what ssh-vault is, the words it uses, how to install it and open it.
2. [How to do things](#2-how-to-do-things): step-by-step guides, why each safety step is there, and what to do when something goes wrong.
3. [Every screen and key](#3-every-screen-and-key): the full menu map and every key, for reference.
4. [Security model](#4-security-model): what protects what, and the honest limits.
5. [Internals for developers](#5-internals-for-developers): code layout, build, tests, releases and migration.

> **Tested so far:** the whole program has been tested on one Linux machine, with both ends of every session on that same machine. It has **not yet been tried** on Termux, on a real phone, between two real devices over Wi-Fi, on the ARM builds, through a real `sshd` inside a session, with shells other than bash, or with tmux on Termux. Treat those as untested until they have been.

---

## 1. Start here

### What ssh-vault does

| On the home screen | What it's for |
| --- | --- |
| **1 Send or receive files** | Share files and folders with a phone, tablet or computer on the same Wi-Fi. Both people agree to every file. |
| **2 Lock or unlock a file** | Put a passphrase on one file, so it's safe to send by email, chat or USB stick. |
| **3 Remote Control** | Help someone on their device, or let someone help you on yours, after you say yes. |
| **4 Settings** | Everything else: logging in to your own computers, safety checks, colors, your name, your passphrase. |

### Words you'll see

| Word | What it means |
| --- | --- |
| **Passphrase** | A long password, best made of a few random words. One opens ssh-vault itself; each locked file has its own. |
| **Encrypted** | Scrambled so that only someone with the right key can read it. |
| **Session** | A short-lived connection between devices for sharing files or remote control. It ends when someone closes it, and nothing about it is kept. |
| **Host** | The device that starts a session. It makes the codes. |
| **Guest** | A device that joins a session with a code. (The security section below calls it the *client*.) |
| **One-time code** | 20 letters and numbers, like `7KQ2-9XWM-4TPA-HC3R-YB6N`, that let one person join once, within a few minutes. |
| **Check words** | Three words both screens show when someone joins. If they match, nobody is in the middle. |
| **Safety words** | Five words two guests compare before they send to each other privately. |
| **Private link** | A link between two guests, carried by the host, that the host can't read. |
| **Address** | Where to find a device on the network, like `192.168.1.5:41234`. The part after `:` is the *port*. |
| **IP address** | The number a device has on a network, like `192.168.1.5`. |
| **`.v512` file** | A file locked with a passphrase by ssh-vault. |
| **Command line** | Typing commands to a device instead of tapping or clicking. Also called a *shell*. |
| **SSH** | The standard way to log in to another computer's command line over a network. |
| **Login key** | A file on this device that lets it log in with SSH without typing a password each time. |
| **Database (Postgres)** | PostgreSQL, a database program. ssh-vault keeps part of each session's key in it, on the device that starts the session. |
| **tmux** | A program that keeps a command line running after you leave it. |
| **Termux** | An Android app that gives you a Linux terminal. ssh-vault runs inside it on a phone. |

### What you need

| Need | Why | Termux | Debian / Ubuntu |
| --- | --- | --- | --- |
| `manage-scripts` and the OrangeOS store | installs and starts ssh-vault | see the main [README](../README.md#for-termux) | see the main [README](../README.md#install-from-a-deb-release) |
| PostgreSQL | **only on the device that starts sessions** (the host), and for the file list in My computers | `pkg install postgresql` | `sudo apt install postgresql` |
| OpenSSH client (`ssh`, `scp`, `ssh-copy-id`) | Settings › My computers, and a guest's `h`, `g` and `p` keys | `pkg install openssh` | `sudo apt install openssh-client` |
| OpenSSH server (`sshd`) | only on a device that others log in to with SSH | `pkg install openssh`, then `sshd` | `sudo apt install openssh-server` |
| `tmux` | only for a command line that keeps running | `pkg install tmux` | `sudo apt install tmux` |
| `mpv`, `ffplay` or `vlc` | only to play music or video from one of your computers | any one | any one |

No root (administrator) access is needed for sessions or remote control.

ssh-vault is one program with nothing else to install. There are three builds, and the store picks the right one for you:

| Release file | Runs on |
| --- | --- |
| `ssh-vault-termux-arm64` | Termux on an Android phone or tablet |
| `ssh-vault-linux-x86_64` | Linux on Intel or AMD PCs |
| `ssh-vault-linux-arm64` | ARM Linux, such as an ARM Chromebook or a 64-bit Raspberry Pi system |

### Install

1. Install `manage-scripts`, which brings the store with it. On Termux, use the one-line install in the main [README](../README.md#for-termux).
2. Run `manage-scripts`, choose **store**, move to **ssh-vault** and press **Enter**.
3. The store works out your kind of machine, downloads only the matching build and installs it as `ssh-vault`. A machine that isn't one of the three above gets a message that there is no build for it.
4. ssh-vault now shows in the `manage-scripts` dashboard. Start it from there.

ssh-vault only runs when `manage-scripts` starts it. The exceptions are `ssh-vault v512 …` and `ssh-vault --manifest`, which run anywhere.

### The first time you open it

1. **Choose your passphrase** (at least 8 characters) and type it again. It protects everything ssh-vault keeps on this device. **There is no way to recover it**: if you forget it, ssh-vault can't open its saved settings and you start again.
2. If ssh-vault finds files from the old bash version, it asks first: `m` **Migrate my vault** brings them in (see [Migration](#migration-from-the-bash-version-02x)), `n` **Start fresh** leaves them where they are.
3. The home screen opens. **Press `?` on any screen for a short guide to that screen.**

After that, ssh-vault asks for the passphrase each time. A wrong one makes you wait a little longer each time (1 second, doubling up to 30), and 5 wrong in a row lock it for 15 minutes, even if you restart it. `q` locks and quits. It also locks by itself after 15 minutes of no use; change that in **Settings › Passphrase & auto-lock**.

### Moving around

| Key | Does |
| --- | --- |
| `1`-`9` | open that line (`1`-`4` on the home screen) |
| arrow keys | move between choices (`j` and `k` also work inside menus) |
| `Enter` | open what's chosen |
| `b` or `Esc` | go back one step (`←` too, inside menus) |
| `?` | a short guide to this screen |
| `q` | on the home screen: lock and quit. Inside a menu it goes back |

The smallest window ssh-vault draws in is 64 columns by 22 rows. If boxes look broken, choose **Settings › Look › Symbols** to switch to plain symbols.

---

## 2. How to do things

### Share a file with a device nearby

Both devices need ssh-vault and the **same Wi-Fi or network**. The device that starts (the host) also needs PostgreSQL set up (see [Troubleshooting](#troubleshooting)).

1. On both devices, open ssh-vault and press **1** (Send or receive files).
2. **On the device that starts:** press `o` to start a session. The top of the screen shows *Others join at:* and an address, like `192.168.1.5:41234`.
3. Press `a` and type a name for the other person (only you see it). A one-time code appears.
4. **Give the other person the address and the code another way**, for example in a text message or by reading it out. The code works once, for 5 minutes.
5. **On the other device:** press `j`, type the address, then paste or type the code. Dashes, spaces and capitals don't matter.
6. **Both screens show three check words.** If they are the same, the host presses `y`. If not, press `n` and start again.
7. Either side presses `s` and types the path of a file or folder (for example `~/Pictures/beach.jpg`).
8. **Both devices are asked** whether to allow it. Press `y` on both. Received files land in `~/.local/share/ssh-vault/downloads`; nothing already there is overwritten.
9. When you're done, press `x`. The session ends and its keys are wiped.

### Send a file to someone by email or chat, safely

1. Press **2** (Lock or unlock a file), then **Lock a file**.
2. Type the path of the file, then choose a passphrase for it. A locked copy ending in `.v512` is saved next to it. The original is not changed.
3. Send the `.v512` file any way you like.
4. **Tell the person the passphrase a different way**, for example in a phone call.
5. They open ssh-vault, press **2**, then **Unlock a file**, and type the path and the passphrase. The original comes back next to the `.v512` file.

From the command line you can also run `ssh-vault v512 seal <file>` and `ssh-vault v512 open <file>`.

### Get help on your device

1. The helper starts a session (next section) and gives you an address and a code another way.
2. Press **3** (Remote Control), then **Get help on this device**.
3. Type the address, then the code. Check that the three words match the helper's screen.
4. Your screen asks whether the helper may control this device. **Nothing happens until you press `y`.**
5. While they help, a **red bar** shows on every screen, and everything they run is written to your activity log.
6. **Press `!` on any screen to stop it at once.** It also stops by itself after 15 minutes with no activity, or 8 hours in all.

### Help someone on their device

1. Both devices on the same Wi-Fi. Press **3** (Remote Control), then **Help someone else**. (This device needs PostgreSQL set up, like any host.)
2. Press `a` to make a code, and give the address and code to the other person another way.
3. When they join and the words match, press `y`. Then wait: they are asked on their own screen.
4. Once they say yes: `h` opens their command line (type `exit`, or press `Ctrl-]`, to come back), `t` opens one that keeps running if you leave, `c` runs one command.
5. `x` ends the session.

Only the device that joins can be controlled. Nobody can take control of the device that started the session.

### Log in to your own computer (classic SSH)

This is for a computer you run yourself, such as a home server, that has `sshd` running.

1. **Settings › My computers › Set up a computer.** Type `user@address`. It asks for the computer's normal password once. If it asks *Are you sure you want to continue connecting*, type `yes`. After this no password is needed.
2. **Settings › My computers › Connect to a computer.** Type `user@address` and press Enter on each question to keep the suggested answer. This also links to the computer's database.
3. Now **Command line** and **Files** in the same menu work with that computer.
4. **Disconnect** when you're done.

### Why each safety step is there

| Step | Why |
| --- | --- |
| A passphrase to open ssh-vault | Your saved settings, keys and logs are encrypted with it. A lost or stolen device shows nothing while ssh-vault is locked. |
| Auto-lock | A device left unlocked on a table locks itself, and any open session ends. |
| Giving the code another way | Someone who sees only the network traffic never sees the code, so they can't join. |
| Codes that work once, for minutes | A code that leaks later is already useless. |
| Three check words | If someone tried to sit between the two devices, the words would differ. |
| Asking about every file on both sides | Nothing lands on your device, and nothing leaves it, without a yes. |
| Five safety words on a private link | Compared by voice, not through the host, they show the host isn't reading along. |
| Keys that change as you go | A key found later opens only a small slice of one session. |
| Nothing kept after a session | There's no lasting pairing for someone to steal; each session starts fresh. |
| A silent port | Devices without a code get no answer at all, so a scan of your network doesn't see ssh-vault. |
| Yes on the helped device, a red bar, and `!` | Remote control can never start or continue without the helped person knowing and agreeing. |
| A separate passphrase on each locked file | The file is useless without it, so it's safe to send by any route. |

### Troubleshooting

| What you see | What to do |
| --- | --- |
| *this device needs its own database to start a session* | Install PostgreSQL on this device and start it, then set it in **Settings › My computers › Database login › Database on this device**. Only the device that starts sessions needs this. |
| Joining does nothing, or times out | Check both devices are on the same Wi-Fi, and that you typed the whole address including the part after `:`. Guest Wi-Fi networks often stop devices from seeing each other. |
| The code doesn't work | Codes work once and for 5 minutes (change that in **Settings › Sessions & remote control**). Ask the host to press `a` for a new one. |
| The check words are different | Press `n`. Someone may be in the middle, or the code went to the wrong person. Make a new code and give it another way. |
| The session ended by itself | A session ends if either device changes network, locks, or quits, or if the host ends it. Start a new one. |
| A file didn't arrive | Both sides have to press `y`, within 3 minutes. Look in `~/.local/share/ssh-vault/downloads`. |
| Boxes and symbols look broken | **Settings › Look › Symbols**, then choose plain. |
| The screen is cut off | Make the window at least 64 columns wide and 22 rows tall, or turn a phone sideways. |
| ssh-vault won't start | Start it from `manage-scripts`, not on its own. |
| It says to wait, or that it's locked | After 5 wrong passphrases it locks for 15 minutes. Wait, then try again. |
| Unlocking a `.v512` file fails | Check the passphrase. If the file was changed or damaged on the way, unlocking fails on purpose. Files from the old bash version open only on a device that ran **Migrate my vault**. |
| *Play music or video* doesn't work | Install `mpv`, `ffplay` or `vlc` on this device. Locked `.v512` items can't be played. |
| Warnings above 0 at the top | See **Settings › Safety & activity**. Usually the database is open to the whole network, or many half-open connections were seen. |
| You think someone got in | **Settings › Safety & activity › Cut every connection now**, then **Make a new login key**, then set up your computers again. |

---

## 3. Every screen and key

### The menu map

```text
Home
├─ 1 Send or receive files            (the session screen; d on home)
├─ 2 Lock or unlock a file            (k on home)
│   ├─ Lock a file                    s
│   ├─ Unlock a file                  o
│   └─ Update old locked files        r
├─ 3 Remote Control
│   ├─ Get help on this device
│   ├─ Help someone else
│   └─ Time limits & settings
└─ 4 Settings
    ├─ My computers                   (classic SSH)
    │   ├─ Connect to a computer      c (also on home)
    │   ├─ Set up a computer          p (also on home)
    │   ├─ Disconnect
    │   ├─ Command line ›  Open its command line · One that keeps running · Run one command
    │   ├─ Files ›         Browse & download · Play music or video · Share a file from here
    │   ├─ Permission ›    Ask a computer · Answer requests · Approve others first
    │   ├─ Saved computers & keys
    │   └─ Database login ›  Login when connected · Database on this device
    ├─ Safety & activity
    │   ├─ Cut every connection now
    │   ├─ Check this device ›  What's connected now · Network speed · Device health · Database health
    │   ├─ Activity log
    │   ├─ Write an incident note
    │   ├─ Block an address
    │   └─ Make a new login key
    ├─ Look ›  Colors · Symbols
    ├─ About you ›  Name & device · Bio & badge
    ├─ Passphrase & auto-lock ›  Change passphrase · Auto-lock time
    └─ Sessions & remote control
```

Every menu shows **ABOUT THIS** on the right: what the chosen line does, in plain words. Letter keys shown beside an item work in that menu.

### Where the old screens went

| In 1.0.1 | Now |
| --- | --- |
| `d` Doors | Home **1**, Send or receive files (`d` still works) |
| `k` .v512 Files | Home **2**, Lock or unlock a file (`k` still works) |
| `r` on the Doors screen | Home **3**, Remote Control › Help someone else (`r` still works on the session screen) |
| Desk 1 Data Transfer & Hosting | Settings › My computers, and its Files menu |
| Desk 2 Remote Control (classic) | Settings › My computers › Command line and Permission; Emergency Revoke is Settings › Safety & activity › Cut every connection now |
| Desk 3 Security Desk | Settings › Safety & activity, and its Check this device menu |
| Desk 4 Settings & Profile | Settings › Look, About you, Passphrase & auto-lock, My computers › Database login, Sessions & remote control |
| Theme, Glyphs | Look › Colors, Symbols |
| Approval Gate | My computers › Permission › Approve others first |
| Tunnel Postgres role / Default Local Postgres URI | My computers › Database login |
| Door Sessions | Sessions & remote control (also Remote Control › Time limits & settings) |
| Re-sign key | Safety & activity › Make a new login key (now asks y/n first) |

### The session screen

Home **1** opens it for files; home **3** opens it for remote control.

| Key | Who | Does |
| --- | --- | --- |
| `o` | anyone | Start a file session on this device (you become the host) |
| `r` | anyone | Start a remote control session on this device (same as Remote Control › Help someone else) |
| `j` | anyone | Join a session: type the host's address (or a saved host's number), then the code |
| `a` | host | Add a person: make their one-time code |
| `s` | both | Send a file or folder (not in a remote control session) |
| `d` | host | Remove a person |
| `l` | guest | Open a private link to another guest |
| `u` | guest | Close a private link |
| `h` | guest, files | The host's command line, through OpenSSH inside the session |
| `g` | guest, files | The host's database, through the session |
| `p` | guest, files | Set up an SSH login on the host, through the session |
| `h` `t` `c` | host, remote control | A command line, one that keeps running (tmux), or one command on the guest |
| `x` | both | End the session (host) or leave it (guest). Every key in it is wiped |
| `!` | helped guest | End remote control at once, from any screen |
| `y` / `n` | both | Answer a question shown on screen. No answer in 3 minutes counts as no |
| `b` / `?` | both | Back / help |

#### Pairing in detail

1. **Host:** start the session. The screen shows this device's address and port. A host needs its own database set first, because part of each session's key lives there.
2. **Host:** press `a`. ssh-vault makes a **20-character one-time code** for one person, shown in groups like `7KQ2-9XWM-4TPA-HC3R-YB6N`. It works for 5 minutes by default (1 to 15, in Settings › Sessions & remote control) and only once.
3. **Guest:** press `j`, type the host's `address:port`, and paste the code. Case, dashes and spaces don't matter, and `O`, `I` and `L` are read as `0`, `1` and `1`.
4. **Both screens show three check words.** The host presses `y` only if the guest's screen shows the same three. No answer in 3 minutes counts as no.

The code also fixes what the session is for: a code made in a file session can't open remote control, and the other way round.

#### Files and folders

- Files and folders go both ways. Each side sees whether it is a file or a folder, its size and file count, and presses `y` or `n`.
- Links and special files inside a folder are skipped. A folder can hold up to 200,000 files.
- The whole item is checked with SHA-512 when it arrives. A name already taken gets ` (2)` added.

#### Private links between guests

1. A guest presses `l` and picks the other guest.
2. The host is asked once whether to carry the link. From then on the host sees only how many bytes pass.
3. Both guests see **five safety words**. Compare them by voice or another app, **not through the host**, and press `y` only if all five match.
4. No file moves until both have pressed `y`. Then `s` offers the private link as a destination, and each file is still asked about on both guests.

A guest can hold up to 8 links. A link also ends when either guest leaves, the session closes or either app locks.

#### Remote control

- The shell runs as the helped device's own user, in a terminal ssh-vault opens itself, with `SSH_VAULT_REMOTE=1` set. No `sshd` and no root are needed there.
- Each shell opened and ended, and each command's text, goes in the helped device's security log. Keystrokes inside a shell are not logged.
- `t` needs tmux installed on the helped device.
- A remote control session carries nothing else: no file transfers, no private links and no SSH. While the helper works, the helped device's idle lock counts it as activity.

### My computers (classic SSH)

These connect to a computer's own `sshd` across the network, outside any session, as the bash version did.

| Item | Does |
| --- | --- |
| Connect to a computer | Opens an SSH tunnel from `127.0.0.1:15432` here to the computer's database. The top shows the computer once linked |
| Set up a computer | Sends this device's Ed25519 login key with `ssh-copy-id` (once per computer) |
| Disconnect | Closes the tunnel |
| Command line › | Its command line, a tmux one, or one command |
| Files › Browse & download | Lists the computer's file list. Type a number to download it with `scp` through the tunnel |
| Files › Play music or video | Plays from the computer (needs `mpv`, `ffplay` or `vlc`; `.v512` items can't be played) |
| Files › Share a file from here | Run **on the computer**: adds a file, folder or media item to its list, locked as `.v512` if you choose |
| Permission › | A request-and-approve queue, used only when the computer turned on **Approve others first** |
| Saved computers & keys | Computers you've connected to, their pinned keys, and your own key |
| Database login › | The database user and name Connect uses, and this device's own database address (needed to host a session) |

### Safety & activity

| Item | Does |
| --- | --- |
| Cut every connection now | Closes every tunnel and remote session at once |
| Check this device › What's connected now | What is listening. `c` closes ssh-vault's tunnels, `k` stops a program by its number (PID) |
| Check this device › Network speed | Live speed per connection (`q` goes back) |
| Check this device › Device health / Database health | CPU, memory, uptime; whether a database answers |
| Activity log | The security log and your incident notes |
| Write an incident note | A note kept, locked, in your vault |
| Block an address | Uses `sudo ufw`, then `iptables`. If neither works, the address is only written to a local list, which nothing enforces (see [Honest limits](#honest-limits)) |
| Make a new login key | Asks y/n, then makes a new SSH key. Computers that knew the old one need Set up a computer again |

The warnings count rises when the database listens on every network address (`0.0.0.0`), when more than 15 half-open connections are seen, or when an SSH agent that isn't yours is found.

### Settings values

| Item | Range / notes |
| --- | --- |
| Look › Colors | orangeos, cyan, matrix, crimson |
| Look › Symbols | fancy (Nerd Font) or plain |
| About you | Shown on screen and on new keys |
| Change passphrase | Re-locks the vault and logs under the new one |
| Auto-lock time | 1 to 1440 minutes, or never (default 15) |

**Sessions & remote control** (can't be changed while a session is open):

| Setting | Range | Default |
| --- | --- | --- |
| Session (gate) UDP port | 1024-65535 | picked at random from 20000-59999 the first time |
| Code life (minutes) | 1-15 | 5 |
| New keys after at least / at most (MiB) | 1-1024 | 8 / 32 |
| This device's `sshd` port | | 22 (8022 on Termux) |
| Remote control: new keys every (seconds) | 15-600 | 60 |
| Remote control: idle limit (minutes) | 1-1440 | 15 |
| Remote control: total limit (minutes) | 1-1440 | 480 |

### `.v512` files in detail

- A `.v512` file is locked with **its own passphrase** (at least 8 characters). There is no key to pair.
- Unlocking never overwrites an existing file.
- Old bash-version `.v512` files open only on a device that ran **Migrate my vault**, because they were locked with that device's old keys. **Update old locked files** turns them into new passphrase-locked files and keeps a `.old` copy, which it offers to delete.

### Command-line options

```text
ssh-vault --dry-run    (-n)  show what would happen, change nothing
ssh-vault --status     (-s)  print operator, lock state, SSH key, crypto and alerts, then exit
ssh-vault --version    (-v)
ssh-vault --help       (-h)
ssh-vault v512 seal <file>   lock a file to <file>.v512 with a passphrase
ssh-vault v512 open <file>   unlock a .v512 file (never overwrites an existing file)
```

`manage-scripts` offers `--dry-run` and `--status` in its run-options screen.

### Where things are kept

| Path | Holds |
| --- | --- |
| `~/.config/ssh-vault/vault.v1` | The locked vault: settings, saved computers, SSH key, database passwords, old keys |
| `~/.config/ssh-vault/profile.json` | **Not locked**: name, device, theme, symbols, SSH key fingerprint (shown before unlock) |
| `~/.config/ssh-vault/lockout.json` | The wrong-passphrase count, so the lockout survives restarts |
| `~/.config/ssh-vault/known_hosts` | ssh-vault's own pinned host keys |
| `~/.config/ssh-vault/blocked_ips.conf` | The local block list |
| `~/.local/share/ssh-vault/security.sealed.log`, `incident_reports.sealed.log` | Logs, each line locked |
| `~/.local/share/ssh-vault/downloads/` | Received files |
| `~/.local/share/ssh-vault/run/` | Working files while unlocked; wiped on every lock |

Both folders follow `XDG_CONFIG_HOME` and `XDG_DATA_HOME`. Folders are created readable only by you (700), and files too (600).

---

## 4. Security model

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

Settings › My computers uses strict SSH options: ChaCha20-Poly1305 or AES-256-GCM, HMAC-SHA2-512-ETM, Curve25519 and sntrup761 key exchange, Ed25519 or RSA-SHA2-512 host keys, ssh-vault's own `known_hosts` with a question on new hosts, no agent or X11 forwarding, only ssh-vault's key, and new SSH keys every 256 MiB or hour.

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
- **`sshd` is not locked down for you.** For OpenSSH to be reachable only through a Door, set `ListenAddress 127.0.0.1` in the host's `sshd_config` yourself. Settings › My computers then can't reach that host from other devices, because they connect to `sshd` directly.
- **The local ban list is not enforced** by ssh-vault or the gate. Only `ufw` or `iptables` bans block anything.
- **Approve others first** (My computers › Permission) depends on the computer's Postgres queue.
- **The migration backup is not encrypted** (see below).

---

## 5. Internals for developers

### Code layout

Go 1.26 module `github.com/podcastmatt0285/scriptsForOrangeOS/ssh-vault-go`.

| Package | Role |
| --- | --- |
| `cmd/ssh-vault` | Entry point: flags, the `manage-scripts` check, `--manifest`, `v512 seal/open` |
| `internal/tui` | Bubble Tea screens: Door 1, home, nested menus (`menu.go`), wizards, sessions, remote control, help, snapshots |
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

- Screen snapshots for the home screen, the menus and the session screen, at 64x22 and 84x26, live in `internal/tui/testdata`. After a deliberate change in how a screen looks, refresh them with `go test ./internal/tui -update`.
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

- Pushing a tag such as `ssh-vault-v1.0.2` runs `.github/workflows/store-release.yml`. It checks that `ssh-vault --version` matches the tag, runs `go vet` and the tests, and builds three static programs (`CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"`):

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
- Old `.v512` files open only on a migrated device, which keeps the old keys inside its vault for that. Re-lock them with **Update old locked files** to free them from those keys. Old files sealed through `gpg` need the `gpg` program to open.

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
| 1.0.2 | Four-item home screen with everything else under Settings, plain-language help pages and this guide |

---

**Locked by default. Nothing kept after a session. Built for your own devices.**
