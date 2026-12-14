# `store`

The OrangeOS store: browse, install, update and remove extra scripts and programs that are published as GitHub Releases of this repository.

## Usage

`store` is an internal script installed in `/usr/lib/scriptsfororangeos/store` (or `$PREFIX/lib/scriptsfororangeos/store` on Termux) and must be launched through `manage-scripts` (which sets `MANAGE_SCRIPTS_ACTIVE=1`). Direct CLI execution is rejected.

It opens with a short animated splash while the catalog loads in the background. Press any key to skip the splash once loading is done.

## What You See

- **Header:** how many scripts are available, installed and waiting for an update, the current filter, and whether auto-update is on.
- **Explore Catalog (left):** every script in the catalog with a badge:
  - **check mark and version:** installed and up to date
  - **lightning bolt, old and new version:** installed, with an update ready
  - **down arrow and version:** available to install
  - **UNRELEASED:** listed, but with no release (or no build for this machine) yet
- **Script Spotlight (right):** the selected script's description, latest version, release tag prefix, download name, and what **Enter** will do. It appears when the terminal is at least 86 columns wide.
- **Status line (bottom):** the result of the last action.

## Keys

- **Up/Down** or **j/k:** move through the catalog
- **Enter**: download and install the selected script, or update it to the latest release
- **x**: uninstall the selected script
- **u**: update every installed script that has an update ready
- **f** (or **Left/Right**): cycle the filter from All to Installed to Updates and back
- **a**: turn auto-update on or off
- **r**: reload the catalog and release list from GitHub
- **q** or **Esc**: go back to `manage-scripts`

## Where Things Go

- Installed scripts: `~/.local/share/manage-scripts/store/<name>`. `manage-scripts` lists them on its dashboard, so you run them from there.
- Installed versions: `~/.local/share/manage-scripts/store/.versions`
- Settings: `~/.config/manage-scripts/store.conf` (`AUTO_UPDATE=true` by default)

## Updates

With auto-update on, the store updates installed scripts each time it loads the catalog. With it off, press **Enter** on one script or **u** for all of them. `manage-scripts` also checks for store updates when it starts.

## Compiled Programs

Some scripts, like `ssh-vault`, are compiled programs with one build per machine: `termux-arm64`, `linux-x86_64` or `linux-arm64`. The store picks this machine's build. If there is none, the script shows as unreleased and cannot be installed here.

## Adding a Script to the Store

Each entry in `store.json` has:

```text
name          what the script is called once installed
description   one line shown in the catalog
tag_prefix    release tags for this script start with it, e.g. ssh-vault-v
asset_name    the release file to download (for a plain script)
binary_asset  the release file pattern with {machine} (for a compiled program)
readme        optional: path of its guide in this repository, shown in
              manage-scripts' Instructions pane
```

The store installs the newest release whose tag starts with `tag_prefix` and that is not a draft or pre-release.

## Requirements

- `curl` or `wget`
- Network access to GitHub
