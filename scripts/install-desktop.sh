#!/usr/bin/env bash
# Aggiunge Netward al menu delle applicazioni e al dock (solo per l'utente
# corrente, senza privilegi di amministratore). Va eseguito dalla cartella
# estratta dell'archivio Linux:
#
#   ./install-desktop.sh              installa il lanciatore e l'icona
#   ./install-desktop.sh --uninstall  li rimuove
#
# Il lanciatore punta a netward-gui in questa cartella: se la sposti,
# esegui di nuovo lo script.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
DESKTOP_FILE="$DATA/applications/netward.desktop"
ICON_FILE="$DATA/icons/hicolor/512x512/apps/netward.png"

refresh_caches() {
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$DATA/applications" >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t "$DATA/icons/hicolor" >/dev/null 2>&1 || true
  fi
}

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "$DESKTOP_FILE" "$ICON_FILE"
  refresh_caches
  echo "Lanciatore di Netward rimosso."
  exit 0
fi

BIN="$DIR/netward-gui"
if [[ ! -x "$BIN" ]]; then
  echo "errore: $BIN non trovato o non eseguibile" >&2
  exit 1
fi
if [[ ! -f "$DIR/netward.png" ]]; then
  echo "errore: $DIR/netward.png non trovato" >&2
  exit 1
fi
# Caratteri speciali nel percorso romperebbero la riga Exec del file .desktop.
case "$BIN" in
  *[\"\$\`\\%]*)
    echo "errore: il percorso contiene caratteri non supportati (\" \$ \` \\ %): sposta la cartella" >&2
    exit 1 ;;
esac

mkdir -p "$DATA/applications" "$(dirname "$ICON_FILE")"
cp "$DIR/netward.png" "$ICON_FILE"
chmod 644 "$ICON_FILE"
cat > "$DESKTOP_FILE" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Netward
GenericName=Network scanner
Comment=Scanner di rete semplice e veloce
Exec="$BIN"
Icon=netward
Terminal=false
Categories=Network;System;
StartupWMClass=netward
DESKTOP
refresh_caches
echo "Fatto: Netward compare nel menu delle applicazioni."
echo "Se l'icona non compare subito, esci e rientra nella sessione."
