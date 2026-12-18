# `manage-scripts`

Full-screen interactive terminal dashboard for discovering, inspecting, and running packaged and store scripts. On screen it is called **Locker Room**, the official OrangeOS script manager (the command, package and file names stay `manage-scripts`).

## Startup Splash (Mycelium Court)

When `manage-scripts` starts in a terminal, it plays a 10 second animation while it checks for updates in the background: a basketball drops onto the baseline with a splash, glowing roots spread out beneath it and turn into the half-court lines as the court tilts into view, the lines light up while sparks drift upward, mushrooms and sprouts grow along the baseline and the arc, and the Locker Room name appears. Press any key to skip it.

- Terminals narrower than 36 columns or shorter than 16 rows, and the Linux text console, get a still title card instead.
- Truecolor is used when `COLORTERM` says so or on Termux; other terminals get a warm 256-colour palette.
- There is no splash when output is not a terminal (pipes, scripts).

## Overview

`manage-scripts` scans for **executable** scripts containing the `# CUSTOM_SCRIPT` header across three scopes:

| Scope | Path | Purpose | Editable in-place? |
| --- | --- | --- | --- |
| Packaged | `/usr/lib/scriptsfororangeos` (`$PREFIX/lib/scriptsfororangeos` on Termux) | Internal package-managed scripts installed by `.deb` (such as `cleanup`) | Read-only (offers to copy to `~/.local/bin` to customize safely) |
| User | `~/.local/bin` | Personal user-level scripts and customizations | Yes (`nano -R`, disabled in `--pre-os` mode) |
| Local system | `/usr/local/bin` | Local admin system-wide scripts | Yes (`sudo nano -R` if not writable, disabled in `--pre-os` mode) |

## Script Discovery Metadata

Add these comment headers near the top of any executable script so `manage-scripts` can discover it and present flag toggles:

```bash
#!/bin/bash
# CUSTOM_SCRIPT
# DESC: Short summary displayed in the dashboard
# ARGS: --dry-run --verbose
```

- `CUSTOM_SCRIPT`: required discovery marker.
- `# DESC:`: description shown in the dashboard inspector and control panel, and the start of the instructions when the script has no README.
- `# ARGS:`: space-separated optional flags offered in the run-options screen. `manage-scripts` launches scripts with `--run` followed by any selected flags.

## Instructions Pane

The dashboard's inspector and each script's control panel show the script's **instructions**, not its source code. `manage-scripts` takes them from the first of these that exists:

1. `<name>.md` beside the script, such as `~/.local/bin/backup-notes.md` (your own notes for your own scripts)
2. The script's guide in a cloned copy of this repository: `docs/<name>.md` for a built-in tool, or the `readme` path its `store.json` entry names (for example `ssh-vault-go/README.md`)
3. The guide the `.deb` installs in `/usr/share/doc/scriptsfororangeos/<name>.md`
4. The guide downloaded into `~/.cache/manage-scripts/docs/` (used on Termux, where the `.deb` docs are not copied, and for store scripts)
5. The script's own header: its `# DESC:` description, its `# ARGS:` flags, its `Usage:` line and the comment block at its top

On startup (and after the store closes), `manage-scripts` refreshes that download cache in the background from the repository's `main` branch, at most once a day per guide. `--no-update-check` skips it. Markdown is shown as plain, wrapped text: headings, lists, quotes, code blocks and tables keep their shape, and links show their text.

Press **I** on the dashboard or in a control panel to read the whole guide full-screen. Scroll with **Up/Down** or **J/K**, page with **Space**/**PgDn** and **B**/**PgUp**, jump with **g**/**G**, and go back with **Q**, **Esc** or **Enter**.

## Keyboard Shortcuts

- **Up/Down** or **J/K** — move through lists and menus
- **Enter** — open the selected script's control panel
- **R** — run the selected live script
- **E** — edit a custom script in restricted `nano` (disabled in `--pre-os` mode)
- **I** — read the selected script's instructions full-screen
- **S** — start OrangeOS (exit Locker Room and continue boot)
- **B** — reboot the device (with confirmation)
- **Space** — toggle flags in the run-options screen
- **Q** or **Esc** — quit or go back

## CLI Options & Self-Updater

```bash
manage-scripts [--pre-os] [--no-update-check] [--version] [--help]
```

- `--pre-os` — run in OrangeOS pre-OS admin-layer mode (implies `--no-update-check` and disables `nano` editing)
- `--no-update-check` — skip the startup GitHub Releases check, the store update check and the instructions download
- `--version`, `-v` — print the installed version and exit
- `--help`, `-h` — show usage and exit

On interactive startup (`[ -t 0 ]`), `manage-scripts` checks GitHub Releases for a newer `.deb` (with a short timeout via `curl` or `wget`). If a newer version is available, it prompts to download it to `/tmp/` and install it with `sudo apt install -y`.

## Requirements

- Bash, `tput` (`ncurses-bin`), `grep`, `sed`, `sort`, `fold`, `wc`
- `nano` (optional, for built-in editing)
- `curl` or `wget` (optional, for the startup update check)
- `sudo` and `apt` (for publishing to `/usr/local/bin` or installing updates)
