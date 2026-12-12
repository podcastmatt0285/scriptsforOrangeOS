# `cleanup`

Guided five-step Debian/Ubuntu system maintenance and cleanup utility with a pastel terminal interface and dry-run preview mode.

## Usage

`cleanup` is an internal script installed in `/usr/lib/scriptsfororangeos/cleanup` (or `$PREFIX/lib/scriptsfororangeos/cleanup` on Termux) and must be launched through `manage-scripts` (which sets `MANAGE_SCRIPTS_ACTIVE=1`). Direct CLI execution is rejected.

When launched from `manage-scripts`, you can toggle these optional flags:

```text
--dry-run, -n   Preview supported maintenance actions without modifying the system
--no-upgrade    Clean caches, packages, and logs only; skip apt upgrades
```

## Five Maintenance Stages

1. **Initial snapshot:** records root filesystem availability and displays disk and memory usage.
2. **APT cleanup:** runs `apt-get clean`, `apt-get autoremove --purge`, and purges residual (`rc`) package configs.
3. **Logs and caches:** vacuums `systemd` journal logs older than 7 days, clears `~/.cache/thumbnails`, removes unused Flatpak runtimes, and removes disabled Snap revisions (when those tools are installed).
4. **Updates:** refreshes APT package lists and applies upgrades unless `--no-upgrade` is set.
5. **Final status:** displays updated disk/memory usage, estimates root disk space reclaimed, and checks `/var/run/reboot-required`.

## Requirements

- Debian/Ubuntu-based system with `apt-get` and `dpkg`
- Standard utilities: `df`, `free`, `awk`, `du`
- `sudo` privileges for system-level package and journal cleanup
- Optional: `journalctl`, `flatpak`, `snap`
