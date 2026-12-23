# Release Notes — Netward v0.1.0

**Data di rilascio / Release Date:** 23 Dicembre 2026 / December 23, 2026

---

## Italiano

### Prima Release (`v0.1.0`)
Questa è la prima release pubblica di **Netward**.

### Note di rilascio e limitazioni note

* **Firma dell'applicazione (Gatekeeper):** L'app è firmata solo *ad-hoc*, quindi su un altro Mac macOS la blocca al primo avvio. Per aprirla, fai **tasto destro > Apri** sull'icona dell'applicazione, oppure rimuovi l'attributo di quarantena da terminale con il comando:
  ```bash
  xattr -cr Netward.app
  ```
* **Compatibilità macOS 27:** I campi **MAC** e **Vendor** restano vuoti su macOS 27.
* **Localizzazione:** L'interfaccia e i messaggi sono attualmente disponibili solo in italiano (vedi `T4.2-bis` e `T6.8`).

---

## English

### Initial Release (`v0.1.0`)
This is the initial public release of **Netward**.

### Release Notes & Known Limitations

* **Code Signing (Gatekeeper):** The app is only *ad-hoc* signed, so macOS will block it when opened on another Mac. To bypass this, **right-click > Open** on the application icon, or remove the quarantine attribute via Terminal using:
  ```bash
  xattr -cr Netward.app
  ```
* **macOS 27 Compatibility:** The **MAC** and **Vendor** fields remain empty on macOS 27.
* **Localization:** The user interface and system messages are currently available in Italian only (see `T4.2-bis` and `T6.8`).
