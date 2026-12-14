#!/bin/bash
set -euo pipefail

APP_NAME="scriptsfororangeos"
ARCH="all"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Determine version: CLI arg > latest git tag > fallback
RAW_VERSION="${1:-$(git -C "$ROOT_DIR" describe --tags --abbrev=0 2>/dev/null || echo "0.1.0")}"
VERSION="${RAW_VERSION#v}"

BUILD_DIR="$ROOT_DIR/dist/${APP_NAME}_${VERSION}_${ARCH}"
OUT_DEB="$ROOT_DIR/dist/${APP_NAME}_${VERSION}_${ARCH}.deb"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/DEBIAN" "$BUILD_DIR/usr/bin" "$BUILD_DIR/usr/lib/$APP_NAME" "$BUILD_DIR/usr/share/doc/$APP_NAME"
chmod 0755 "$BUILD_DIR" "$BUILD_DIR/DEBIAN" "$BUILD_DIR/usr" "$BUILD_DIR/usr/bin" "$BUILD_DIR/usr/lib" "$BUILD_DIR/usr/lib/$APP_NAME" "$BUILD_DIR/usr/share" "$BUILD_DIR/usr/share/doc" "$BUILD_DIR/usr/share/doc/$APP_NAME"

install -m 0755 "$ROOT_DIR/manage-scripts" "$BUILD_DIR/usr/bin/manage-scripts"
sed -i "s/^APP_VERSION=.*/APP_VERSION=\"$VERSION\"/" "$BUILD_DIR/usr/bin/manage-scripts"
install -m 0755 "$ROOT_DIR/cleanup" "$BUILD_DIR/usr/lib/$APP_NAME/cleanup"
install -m 0755 "$ROOT_DIR/store" "$BUILD_DIR/usr/lib/$APP_NAME/store"
install -m 0644 "$ROOT_DIR/store.json" "$BUILD_DIR/usr/lib/$APP_NAME/store.json"
install -m 0644 "$ROOT_DIR/README.md" "$BUILD_DIR/usr/share/doc/$APP_NAME/README.md"
install -m 0644 "$ROOT_DIR/docs/manage-scripts.md" "$BUILD_DIR/usr/share/doc/$APP_NAME/manage-scripts.md"
install -m 0644 "$ROOT_DIR/docs/cleanup.md" "$BUILD_DIR/usr/share/doc/$APP_NAME/cleanup.md"
install -m 0644 "$ROOT_DIR/docs/store.md" "$BUILD_DIR/usr/share/doc/$APP_NAME/store.md"

INSTALLED_SIZE=$(du -sk "$BUILD_DIR/usr" | cut -f1)

cat > "$BUILD_DIR/DEBIAN/control" <<EOF
Package: $APP_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: podcastmatt0285 <https://github.com/podcastmatt0285/scriptsforOrangeOS>
Depends: bash, coreutils, grep, sed, ncurses-bin
Recommends: nano, sudo, apt, curl
Installed-Size: $INSTALLED_SIZE
Homepage: https://github.com/podcastmatt0285/scriptsforOrangeOS
Description: Terminal script manager and system cleanup utility for OrangeOS
 Scripts for OrangeOS provides two interactive terminal utilities:
  - manage-scripts: full-screen dashboard for discovering, running,
    editing, and generating reusable custom Bash script blueprints.
  - cleanup: guided five-step Debian/Ubuntu maintenance utility with
    dry-run preview support.
EOF

dpkg-deb --build --root-owner-group "$BUILD_DIR" "$OUT_DEB"
echo "Built: $OUT_DEB"
