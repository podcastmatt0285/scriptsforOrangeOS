# `manage-scripts`

Full-screen interactive terminal dashboard for discovering, running, editing, and generating reusable custom Bash scripts.

## Overview

`manage-scripts` scans for **executable** scripts containing the `# CUSTOM_SCRIPT` header across three scopes:

| Scope | Path | Purpose | Editable in-place? |
| --- | --- | --- | --- |
| Packaged | `/usr/lib/scriptsfororangeos` (`$PREFIX/lib/scriptsfororangeos` on Termux) | Internal package-managed scripts installed by `.deb` (such as `cleanup`) | Read-only (offers to copy to `~/.local/bin` to customize safely) |
| User | `~/.local/bin` | Personal user-level scripts and customizations | Yes (`nano`) |
| Local system | `/usr/local/bin` | Local admin system-wide scripts | Yes (`sudo nano` if not writable) |

Draft blueprints are stored in `~/.incomplete_scripts` until you publish them to `/usr/local/bin`.

## Script Discovery Metadata

Add these comment headers near the top of any executable script so `manage-scripts` can discover it and present flag toggles:

```bash
#!/bin/bash
# CUSTOM_SCRIPT
# DESC: Short summary displayed in the dashboard
# ARGS: --dry-run --verbose
```

- `CUSTOM_SCRIPT`: required discovery marker.
- `# DESC:`: description shown in the dashboard preview and control panel.
- `# ARGS:`: space-separated optional flags offered in the run-options screen. `manage-scripts` launches scripts with `--run` followed by any selected flags.

## Keyboard Shortcuts

- **Up/Down** or **J/K** — move through lists and menus
- **Enter** — open the selected script's control panel or launch the blueprint wizard
- **R** — run a live script or publish a selected draft
- **E** — edit a custom script (or copy a packaged script to `~/.local/bin` to customize)
- **N** — launch the new blueprint wizard
- **Space** — toggle flags in the run-options screen
- **Q** or **Esc** — quit or go back

## CLI Options & Self-Updater

```bash
manage-scripts [--no-update-check] [--version] [--help]
```

- `--no-update-check` — skip the startup GitHub Releases check
- `--version`, `-v` — print the installed version and exit
- `--help`, `-h` — show usage and exit

On interactive startup (`[ -t 0 ]`), `manage-scripts` checks GitHub Releases for a newer `.deb` (with a short timeout via `curl` or `wget`). If a newer version is available, it prompts to download it to `/tmp/` and install it with `sudo apt install -y`.

## Requirements

- Bash, `tput` (`ncurses-bin`), `grep`, `sed`, `sort`, `fold`, `wc`
- `nano` (optional, for built-in editing)
- `curl` or `wget` (optional, for the startup update check)
- `sudo` and `apt` (for publishing to `/usr/local/bin` or installing updates)
