#!/usr/bin/env bash
# Crea l'archivio di distribuzione per Linux o Windows, dopo
# `cargo build --release --workspace`.
#
# Uso:
#   ./scripts/package.sh linux      # dist/Netward-<versione>-linux-<arch>.tar.gz
#   ./scripts/package.sh windows    # dist/Netward-<versione>-windows-<arch>.zip
#
# Accanto all'archivio scrive anche il file .sha256 con la somma di controllo.
# Variabili facoltative: BIN_DIR (default target/release), DIST_DIR (default dist).
# Per macOS esiste scripts/make_app.sh (bundle .app).
set -euo pipefail

cd "$(dirname "$0")/.."

OS="${1:-}"
case "$OS" in
  linux|windows) ;;
  *) echo "uso: $0 linux|windows" >&2; exit 2 ;;
esac

BIN_DIR="${BIN_DIR:-target/release}"
DIST_DIR="${DIST_DIR:-dist}"
EXT=""
if [[ "$OS" == "windows" ]]; then EXT=".exe"; fi

VERSION="$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')"
case "$(uname -m)" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) ARCH="$(uname -m)" ;;
esac

NAME="Netward-${VERSION}-${OS}-${ARCH}"
STAGE="${DIST_DIR}/${NAME}"

for b in netward netward-gui; do
  if [[ ! -f "${BIN_DIR}/${b}${EXT}" ]]; then
    echo "errore: ${BIN_DIR}/${b}${EXT} non trovato (esegui prima cargo build --release --workspace)" >&2
    exit 1
  fi
done

echo "== composizione di ${NAME}"
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "${BIN_DIR}/netward${EXT}" "${BIN_DIR}/netward-gui${EXT}" "$STAGE/"
if [[ "$OS" == "linux" ]] && command -v strip >/dev/null 2>&1; then
  strip "$STAGE/netward" "$STAGE/netward-gui" || true
fi

cp LICENSE README.md README-it.md "$STAGE/"
if [[ -f THIRD-PARTY-LICENSES ]]; then
  cp THIRD-PARTY-LICENSES "$STAGE/"
else
  echo "avviso: THIRD-PARTY-LICENSES non trovato (make licenses)" >&2
fi
if [[ -d licenses ]]; then
  mkdir -p "$STAGE/licenses"
  cp licenses/* "$STAGE/licenses/"
else
  echo "avviso: cartella licenses/ non trovata (UFL-1.0.txt)" >&2
fi
if [[ "$OS" == "linux" ]]; then
  # Icona e script per aggiungere Netward al menu e al dock (vedi il README)
  cp assets/netward.png "$STAGE/netward.png"
  cp scripts/install-desktop.sh "$STAGE/install-desktop.sh"
  chmod +x "$STAGE/install-desktop.sh"
elif [[ -f assets/icon.png ]]; then
  cp assets/icon.png "$STAGE/icon.png"
fi

echo "== archivio"
if [[ "$OS" == "linux" ]]; then
  ARCHIVE="${NAME}.tar.gz"
  rm -f "${DIST_DIR}/${ARCHIVE}"
  tar -C "$DIST_DIR" -czf "${DIST_DIR}/${ARCHIVE}" "$NAME"
else
  ARCHIVE="${NAME}.zip"
  rm -f "${DIST_DIR}/${ARCHIVE}"
  if command -v 7z >/dev/null 2>&1; then
    (cd "$DIST_DIR" && 7z a -tzip -bso0 "$ARCHIVE" "$NAME")
  elif command -v zip >/dev/null 2>&1; then
    (cd "$DIST_DIR" && zip -qr "$ARCHIVE" "$NAME")
  else
    (cd "$DIST_DIR" && powershell -NoProfile -Command \
      "Compress-Archive -Path '$NAME' -DestinationPath '$ARCHIVE'")
  fi
fi

echo "== somma di controllo"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST_DIR" && sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256")
else
  (cd "$DIST_DIR" && shasum -a 256 "$ARCHIVE" > "${ARCHIVE}.sha256")
fi

rm -rf "$STAGE"
echo "fatto: ${DIST_DIR}/${ARCHIVE}"
