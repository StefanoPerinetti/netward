# Translating Netward

[Italiano](TRANSLATING-it.md) | **English**

Netward is available in **English** and **Italian**. A translation is a single text file, and you do not need to know Rust to write one. This guide explains how.

## What you need

- A GitHub account (to send the translation), or just a text editor and an e-mail to the maintainer.
- A text editor that saves UTF-8 (any modern one does).
- Optional: Rust, if you want to try your translation on your own computer before sending it (see [Try it](#try-it)).

## Steps

1. **Pick the language code**: the lowercase two-letter ISO 639-1 code (`fr`, `de`, `es`, `pt`...). For a regional variant add the region, for example `pt-br`.
2. **Copy the reference file.** The English texts live in `crates/core/locales/en.toml`. Copy it to `crates/core/locales/<code>.toml` (for example `fr.toml`).
   On GitHub you can do all of this from the web page: open `en.toml`, copy the text, then **Add file > Create new file** in the same folder.
3. **Translate the texts**, only what is between the quotes:

   ```toml
   gui_menu_file = "File"                     # key = "text": translate the text
   cli_summary_alive = "Alive hosts: {alive} of {total} scanned in {seconds}s"
   ```

4. **Add the language to the list.** Open `crates/core/src/i18n.rs`, find `LOCALES` and add one line with the code, the name of the language **written in that language**, and the file:

   ```rust
   ("fr", "Français", include_str!("../locales/fr.toml")),
   ```

   If you would rather not touch Rust, send only the `.toml` file and say so in your message: the maintainer will add that line.
5. **Send it**: open a pull request (or an issue with the file attached).

## Rules for the texts

- **Keep the keys** (the part before `=`) exactly as they are. The file must contain **the same keys as `en.toml`**: no missing ones, no extra ones. The automatic tests check this.
- **Keep every placeholder** written between curly braces (`{count}`, `{path}`, `{detail}`...) exactly as written, and use each one. You can move it where your grammar needs it, but you cannot rename or remove it.
- **No plural forms.** Messages are written so that they work for any number ("Hosts found: {count}"). Do not add "1 host / 2 hosts" variants.
- **Short texts.** Buttons and labels have little room: keep them about as long as the English ones. Menu items that end with `...` keep the three dots.
- **Technical terms stay as they are** when they are the common usage in your language: IP, MAC, ARP, ICMP, TCP, DNS, CSV, JSON, TXT, Vendor, Banner, Hostname. Use the words your operating system uses for things like "File", "Preferences" or "Browse".
- **Do not translate**: option names (`--threads`), file names, the CSV header, the JSON keys, `csv/json/txt`. They are not in the file anyway.
- **Quotes and special characters.** Texts are TOML strings: to write a double quote use `\"`, for a backslash use `\\`. A single quote or an accent needs no escaping.
- **Be consistent.** Choose one word for "host", one for "alive/dead", and use it everywhere.

### Not translated (known limits)

- Error messages produced by the command-line parser itself (for example "unexpected argument") are always English.
- Technical log messages for developers are not translated.
- The graphical interface bundles fonts for the **Latin, Cyrillic and Greek** alphabets. Chinese, Japanese, Korean, Arabic, Hebrew, Thai, Hindi and similar need a system font to be loaded, which is not implemented yet: open an issue if you want to work on one of them.
- Exported files (CSV, JSON, TXT) are identical in every language, on purpose.

## Try it

With Rust installed:

```bash
cargo test -p netward-core            # checks that your file is complete and the placeholders match
cargo run -p netward-gui              # graphical interface; choose the language in Tools > Preferences
cargo run -p netward-cli -- --lang fr 192.168.1.0/24 --help    # command line
```

`NETWARD_LANG=fr` also forces the language. Check the screens that matter most: the main window with a scan in progress, **Tools > Preferences**, **File > Export...** and the `--help` output. Look for texts that are cut off.

Without Rust, the same tests run automatically on your pull request, and the maintainer can build it for you to look at.

## When the English text changes

When a new text is added to the program, the maintainer adds the new key to **every** language file, with the English text and a `# TODO` comment above it. Search your file for `TODO` to find what is left to translate. Until a text is translated, the interface simply shows the English one. If you change the meaning of an existing text, please say so in the pull request.

## Review and credits

A review by another native speaker is always welcome: open an issue or a pull request with your remarks. Translators are credited in the release notes.
