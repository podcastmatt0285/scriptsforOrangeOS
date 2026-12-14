# Scripts for OrangeOS

> **A small terminal workshop for everyday Linux maintenance and your own reusable scripts.**
>
> `scriptsforOrangeOS` brings together a guided system-cleanup utility and an interactive script manager. Use the manager to keep executable scripts organized, run them with optional flags, and turn new ideas into reusable Bash blueprints. Use the cleanup utility to review and carry out routine package, log, and cache maintenance.

---

## At a glance

| Tool | What it does | Best for |
| --- | --- | --- |
| [`manage-scripts`](./manage-scripts) | Interactive terminal dashboard for finding, running, editing, and publishing custom scripts; includes a blueprint wizard ([detailed guide](./docs/manage-scripts.md)) | Building and organizing a personal collection of command-line utilities |
| [`cleanup`](./cleanup) | Guided five-step maintenance sequence with a preview mode ([detailed guide](./docs/cleanup.md)) | Clearing selected caches and unused packages, reviewing updates, and checking disk and memory status |
| [`store`](./store) | Catalog for installing, updating and removing extra scripts published as GitHub Releases, opened from `manage-scripts` ([detailed guide](./docs/store.md)) | Getting add-ons like `ssh-vault` and keeping them up to date |
| [`ssh-vault`](./ssh-vault-go) | Passphrase-locked dashboard for SSH, Postgres and sealed `.v512` files, with three-hole Door sessions for transfers and remote control between your own devices ([detailed guide](./ssh-vault-go/README.md)) | Moving files and working between your own devices on the same network |

`manage-scripts` and `cleanup` are Bash scripts with colorful terminal interfaces. You can install them system-wide from a `.deb` package (which installs to `/usr/bin`) or run them directly from a cloned repository. `ssh-vault` is a Go program installed from the OrangeOS store inside `manage-scripts`; its guide covers installing it.

## Take a tour

### `manage-scripts`: your script workshop

Start the manager to open its full-screen dashboard. It discovers **executable** scripts marked with the `CUSTOM_SCRIPT` header across three scopes:

- `/usr/lib/scriptsfororangeos` (or `$PREFIX/lib/scriptsfororangeos` on Termux) — internal package-managed scripts installed by the `.deb` (such as `cleanup`)
- `~/.local/bin` — user-level scripts and customizations
- `/usr/local/bin` — local system-wide scripts

The dashboard shows discovered scripts as **LIVE** and unfinished blueprints as **DRAFT**. Select an entry to inspect its description, path, size, and its instructions: the script's README when it has one, or otherwise the description, flags and usage from its own header (never its code). Press **I** to read the instructions full-screen. From the control panel you can run a script, edit custom scripts in `nano`, copy a packaged script to `~/.local/bin` to customize it safely without being overwritten on package upgrades, view its full path, or publish a draft into `/usr/local/bin`.

The blueprint wizard creates drafts in `~/.incomplete_scripts`. It asks for a script name, short description, and optional command-line flags, then writes an executable Bash template with a header, color helpers, a dry-run helper, and a placeholder for your task-specific commands. Review and complete the generated script before publishing it.

#### Script discovery metadata

The manager reads a few comment lines at the top of a script to discover it and describe how to run it:

```bash
#!/bin/bash
# CUSTOM_SCRIPT
# DESC: A short explanation shown in the manager
# ARGS: --dry-run --verbose
```

`CUSTOM_SCRIPT` is the discovery marker. `# DESC:` supplies the displayed description, and `# ARGS:` tells the manager which optional flags to offer in its run-options screen. To give one of your own scripts proper instructions, put a Markdown file named after it beside it (for example `~/.local/bin/backup-notes.md`); the manager shows that file in place of the header. The manager starts a managed script with `--run` and adds only the flags selected in that screen. Scripts should handle `--run` if they have their own argument parser.

#### Dashboard keys

- **Up/Down** or **J/K** — move through the dashboard and menus
- **Enter** — open the selected script or action
- **R** — run a live script or publish a selected draft
- **E** — edit the selected script
- **N** — create a new blueprint
- **I** — read the selected script's instructions full-screen (scroll with Up/Down, Space and B)
- **Q** or **Esc** — quit or go back where supported
- **Space** — toggle a flag in the run-options screen

### `cleanup`: a maintenance sequence

`cleanup` presents an interactive launch menu when run from a terminal with no options. Its maintenance sequence is organized into five stages:

1. **Initial snapshot:** records root disk availability and displays disk and memory usage.
2. **APT cleanup:** runs `apt-get clean`, removes unused packages with `autoremove --purge`, and purges residual package configurations.
3. **Logs and caches:** vacuums systemd journal entries older than seven days, clears the user's thumbnail cache, removes unused Flatpak runtimes, and removes disabled Snap revisions when those tools are available.
4. **Updates:** refreshes APT package lists and applies upgrades unless `--no-upgrade` is selected.
5. **Final status:** shows disk and memory usage again, estimates the root disk-space change, and checks whether a reboot is indicated.

The utility invokes privileged operations with `sudo`. Review what a maintenance run will do and make sure you have backups and the necessary permissions before proceeding. Its `--dry-run` option previews actions routed through its dry-run helper; some informational checks still run normally.

## Get started

### Requirements

- A Linux environment with **Bash** and a usable terminal. The interfaces use `tput` and ANSI colors; a terminal with 256-color support gives the intended appearance.
- `manage-scripts` uses common command-line utilities such as `grep`, `sed`, `sort`, `fold`, `wc`, and `nano`. `nano` is needed for the built-in edit actions; you can still use the manager's other features without editing if it is unavailable.
- `cleanup` targets Debian/Ubuntu-style systems with APT and `dpkg`. It also uses standard utilities including `df`, `free`, `awk`, and `du`. `journalctl`, Snap, and Flatpak cleanup are conditional on those tools being installed.
- `sudo` is needed for system cleanup and for publishing or editing files under `/usr/local/bin` when your account does not have permission.

The scripts do **not** currently install dependencies or perform a dependency preflight. Install the tools appropriate for your distribution yourself, and check the roadmap below for the planned dependency-check step.

### Install from a `.deb` release

Download the latest `.deb` from the [GitHub Releases](https://github.com/podcastmatt0285/scriptsforOrangeOS/releases) page and install it with `apt`:

```bash
sudo apt install ./scriptsfororangeos_*_all.deb
```

Once installed, launch the dashboard from anywhere:

```bash
manage-scripts
```

Built-in internal scripts such as `cleanup` live in `/usr/lib/scriptsfororangeos` and are launched through `manage-scripts` (direct CLI execution is rejected).

On startup, `manage-scripts` checks GitHub Releases for a newer `.deb` (using `curl` or `wget` with a short timeout) and prompts to download and install it via `sudo apt install -y` if an update is available. Pass `--no-update-check` to skip the check.

### Build the `.deb` locally

```bash
chmod +x build-deb.sh
./build-deb.sh 0.1.0
```

The package is written to `dist/scriptsfororangeos_0.1.0_all.deb`. Pushing a version tag (for example `git tag v0.1.0 && git push origin v0.1.0`) triggers the GitHub Actions workflow to build and attach the `.deb` to a GitHub Release.

### Clone and launch (from source)

```bash
git clone https://github.com/podcastmatt0285/scriptsforOrangeOS.git
cd scriptsforOrangeOS
chmod +x manage-scripts cleanup
./manage-scripts
```

To start the cleanup utility directly:

```bash
./cleanup
```

When run interactively without flags, `cleanup` opens its launch menu. Choose preview mode before applying changes if you want to inspect the proposed actions first.

### For Termux

#### Install

```bash
pkg install -y ncurses-utils curl && DEB_URL=$(curl -fsSL "https://api.github.com/repos/podcastmatt0285/scriptsforOrangeOS/releases/latest" | grep -m1 '"browser_download_url".*\.deb"' | cut -d '"' -f 4) && curl -fL "$DEB_URL" -o ~/orangeos.deb && dpkg-deb -x ~/orangeos.deb ~/orangeos_extract && mkdir -p "$PREFIX/lib/scriptsfororangeos" && cp ~/orangeos_extract/usr/bin/manage-scripts "$PREFIX/bin/" && cp ~/orangeos_extract/usr/lib/scriptsfororangeos/* "$PREFIX/lib/scriptsfororangeos/" && chmod +x "$PREFIX/bin/manage-scripts" "$PREFIX/lib/scriptsfororangeos/"* && rm -rf ~/orangeos_extract ~/orangeos.deb
```

#### Update

```bash
DEB_URL=$(curl -fsSL "https://api.github.com/repos/podcastmatt0285/scriptsforOrangeOS/releases/latest" | grep -m1 '"browser_download_url".*\.deb"' | cut -d '"' -f 4) && curl -fL "$DEB_URL" -o ~/orangeos.deb && dpkg-deb -x ~/orangeos.deb ~/orangeos_extract && mkdir -p "$PREFIX/lib/scriptsfororangeos" && cp ~/orangeos_extract/usr/bin/manage-scripts "$PREFIX/bin/" && cp ~/orangeos_extract/usr/lib/scriptsfororangeos/* "$PREFIX/lib/scriptsfororangeos/" && chmod +x "$PREFIX/bin/manage-scripts" "$PREFIX/lib/scriptsfororangeos/"* && rm -rf ~/orangeos_extract ~/orangeos.deb
```

### Cleanup options

```text
./cleanup --help
./cleanup --dry-run       # Preview supported maintenance actions
./cleanup --no-upgrade    # Clean without running the APT upgrade stage
./cleanup --run           # Skip the interactive launch menu
```

Options can be combined, for example:

```bash
./cleanup --dry-run --no-upgrade
```

`-n` is an alias for `--dry-run`. Unknown options are rejected. `--run` skips the menu; it does not skip the maintenance sequence.

### Add a script to the manager

1. Create a script in `~/.local/bin` for user-level use, or `/usr/local/bin` for system-wide use.
2. Include the `CUSTOM_SCRIPT` marker and, if useful, `# DESC:` and `# ARGS:` metadata.
3. Make the file executable with `chmod +x path/to/script`.
4. Relaunch or return to the `manage-scripts` dashboard; it refreshes the discovered scripts on each dashboard loop.

Alternatively, choose **Generate Template Blueprint** in the dashboard, complete the wizard, edit and test the draft, and use **Publish to Live** when you are ready. Publishing moves the draft into `/usr/local/bin` and may request administrator permission.

## Roadmap

- [ ] **Add a dependency preflight to `manage-scripts`.** Check for the commands needed by the dashboard and its actions, explain which capabilities are affected when something is missing, and show distribution-appropriate installation guidance. Prefer informing and asking the user over silently installing packages.
- [ ] Document supported OrangeOS versions and test the scripts across a broader range of Linux environments.
- [ ] Expand automated checks for argument handling, discovery metadata, and dry-run behavior.

## Safety and scope

These tools execute shell commands on the machine where you run them. In particular, `cleanup` can remove packages, logs, and caches, and can apply system upgrades; the script manager can execute and publish scripts with the permissions you grant. Read the scripts, inspect generated blueprints, and understand the selected actions before running them with elevated privileges.

This repository contains the two scripts described above, a `.deb` packaging script (`build-deb.sh`), a GitHub Actions release workflow, and this README; it does not include an automated test suite.

## Contributing

Ideas, bug reports, and improvements are welcome. Keep scripts readable, document their purpose with `# DESC:`, list manager-selectable flags with `# ARGS:`, and make destructive or privileged actions clear to the person running them.

---

**Made for the terminal. Built to be explored, adapted, and extended.**
