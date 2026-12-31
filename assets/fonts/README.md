# Embedded fonts

These fonts are compiled into the GUI binary (`include_bytes!`) so the look is the same
on every system. Both are licensed under the SIL Open Font License 1.1 (neither declares a
Reserved Font Name); the full texts are in `licenses/OFL-Inter.txt` and
`licenses/OFL-JetBrainsMono.txt`, and are shipped inside every release archive.

| File | Family | Version | Source | Use |
|---|---|---|---|---|
| `Inter-Regular.ttf` | Inter | 4.1 | https://github.com/rsms/inter | interface text |
| `Inter-SemiBold.ttf` | Inter | 4.1 | https://github.com/rsms/inter | headings, emphasis |
| `JetBrainsMono-Regular.ttf` | JetBrains Mono | 2.304 | https://github.com/JetBrains/JetBrainsMono | IP, MAC, ports, banners |

## Subsetting

The files are *subsets* of the upstream fonts (about 70 KB each instead of 400 KB): Basic Latin,
Latin-1, Latin Extended A and B, Greek, Cyrillic, general punctuation, arrows (U+2190-2193),
the minus sign, bullets and a few UI symbols (U+25CF, U+25CB, U+2713, U+2717, U+25B2, U+25BC).
No OpenType layout features and no hinting (egui does neither). Regenerate with
`fonttools` (`pip install fonttools`), from the upstream `Inter-Regular.ttf`,
`Inter-SemiBold.ttf` (release `extras/ttf/`) and `JetBrainsMono-Regular.ttf` (`fonts/ttf/`):

```
UN="U+0020-007E,U+00A0-00FF,U+0100-024F,U+02C6,U+02DA,U+02DC,U+0370-03FF,U+0400-04FF,\
U+2010-2027,U+2030-203A,U+2044,U+20AC,U+2116,U+2122,U+2190-2193,U+2212,U+2022,U+25CF,\
U+25CB,U+2713,U+2717,U+25B2,U+25BC,U+25B4,U+25BE"
pyftsubset <font>.ttf --unicodes="$UN" --layout-features='' --no-hinting --glyph-names \
  --output-file=<font>.ttf
```

Characters outside these ranges (CJK, Arabic, Hebrew, Devanagari, ...) fall back to egui's
bundled fonts or are not drawn; see `docs/TRANSLATING.md` for the language limits.
