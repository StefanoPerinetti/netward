#!/usr/bin/env bash
# Crea dist/Netward.app (bundle macOS) e un archivio .zip, con firma ad-hoc.
#
# Uso:
#   ./scripts/make_app.sh
# (facoltativo: BUNDLE_ID=altro.identificatore ./scripts/make_app.sh)
#
# Facoltativo: se esiste assets/icon.png (quadrata, 1024x1024) diventa l'icona.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "errore: serve macOS" >&2
  exit 1
fi

# Identificatore del bundle: non cambiarlo dopo la prima distribuzione (i permessi
# di macOS sono legati a questo valore). Si puo sovrascrivere con BUNDLE_ID=...
BUNDLE_ID="${BUNDLE_ID:-io.github.stefanoperinetti.netward}"

VERSION="$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"
APP="dist/Netward.app"
BIN="target/release/netward-gui"

echo "== compilazione (release)"
cargo build --release -p netward-gui
if [[ ! -x "$BIN" ]]; then
  echo "errore: $BIN non trovato" >&2
  exit 1
fi

echo "== creazione del bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# L'eseguibile si chiama come l'app: macOS ne ricava il nome nel menu e nel Monitor Attivita
cp "$BIN" "$APP/Contents/MacOS/Netward"
cp LICENSE "$APP/Contents/Resources/LICENSE"
FOUND_NOTICES=0
for f in THIRD-PARTY-LICENSES THIRD-PARTY-LICENSES.html; do
  if [[ -f "$f" ]]; then
    cp "$f" "$APP/Contents/Resources/$f"
    FOUND_NOTICES=1
  fi
done
if [[ "$FOUND_NOTICES" -eq 0 ]]; then
  echo "avviso: THIRD-PARTY-LICENSES(.html) non trovato (task T5.6c)" >&2
fi

# Testi di licenza che non arrivano via cargo-about (es. Ubuntu Font Licence)
if [[ -d licenses ]]; then
  mkdir -p "$APP/Contents/Resources/licenses"
  cp licenses/* "$APP/Contents/Resources/licenses/"
else
  echo "avviso: cartella licenses/ non trovata (UFL-1.0.txt)" >&2
fi

ICON_KEY=""
if [[ -f assets/icon.png ]]; then
  echo "== icona da assets/icon.png"
  ICONSET="$(mktemp -d)/Netward.iconset"
  mkdir -p "$ICONSET"
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" assets/icon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    sips -z "$((s * 2))" "$((s * 2))" assets/icon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/Netward.icns"
  ICON_KEY="<key>CFBundleIconFile</key><string>Netward</string>"
fi

cat > "$APP/Contents/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
  <key>CFBundleName</key><string>Netward</string>
  <key>CFBundleDisplayName</key><string>Netward</string>
  <key>CFBundleExecutable</key><string>Netward</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSPrincipalClass</key><string>NSApplication</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>NSLocalNetworkUsageDescription</key><string>Netward scans the local network ranges you choose, to find hosts and open services.</string>
  <key>NSHumanReadableCopyright</key><string>Netward is free software, GPL-3.0-or-later.</string>
  ${ICON_KEY}
</dict>
</plist>
PLIST
plutil -lint "$APP/Contents/Info.plist"

# Firma: ad-hoc di default. Con SIGN_IDENTITY="Apple Development: ..." (o un
# Developer ID Application) si firma con quell'identita e hardened runtime.
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  echo "== firma ad-hoc"
  codesign --force --deep --sign - "$APP"
else
  echo "== firma con: $SIGN_IDENTITY"
  codesign --force --deep --options runtime --sign "$SIGN_IDENTITY" "$APP"
fi
codesign --verify --deep --strict "$APP"

ZIP="dist/Netward-${VERSION}-macos-$(uname -m).zip"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"

echo "== pronto"
echo "   app:       $APP"
echo "   archivio:  $ZIP"
