# B33 GOLDHEN


## Features

- Firmware selector and on-console firmware detection
- GoldHEN or HEN payload choice
- Offline cache status and update handling
- Firmware-specific exploit paths from the original host
- Controller-friendly focus and TV-sized layout

The selector remembers the chosen version on the device and compares it with the firmware reported by the PS4 browser. It does not override the detected firmware or change exploit offsets.

Every supported firmware uses the shared GoldHEN v2.4b19 payload. The firmware-specific exploit and kernel patch paths remain selected by the host.

## Firmware versions in the host

10.01, 11.00, 11.50, 11.52, 12.00, 12.02, 12.50, 12.52, 13.00, 13.02, 13.04, 13.50, 13.52, 14.00, 14.02, and 14.04.

## GitHub Pages

Copy the contents of this folder to the root of the `b33goldhen` repository and publish from `main` / `/ (root)`. Relative paths support `https://b33goldhen.github.io/b33goldhen/`.

## Attribution

- GoldHEN: [GoldHEN/GoldHEN](https://github.com/GoldHEN/GoldHEN)

B33 GOLDHEN is independent and is not affiliated with Sony or the upstream projects. Use the host only on a console you own. See [README-14.04-legacy.md](README-14.04-legacy.md) for the previous B33 14.04-only host notes and credits.
