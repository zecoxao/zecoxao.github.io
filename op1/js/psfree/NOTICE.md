# PSFree / Lapse — third-party exploit chain (js/psfree/bundle.js)

`bundle.js` is the **PSFree + Lapse** exploit chain for PS4 firmware 7.00–9.60,
vendored unchanged (except file location) from
**https://github.com/ArabPixel/WebKitty** (`src/psfree-lapse/bundle.js`,
"Feyzee61's PSFree Lapse Bundle", which itself bundles Al-Azif/anonymous
**PSFree** (WebKit stage) and **Lapse** (kernel stage, with the per-firmware
kpatch blobs embedded)).

## License

PSFree and Lapse are licensed under the **GNU Affero General Public License
v3.0 (AGPL-3.0)** (see the header of `bundle.js` and `NOTICE-AGPL` in this
directory). The AGPL applies to this vendored component and to derivative
works of it; the complete corresponding source is this repository (the file
is distributed in source form).

Upstream projects:
- PSFree: https://github.com/nn9dev/psfree (and the anonymous original)
- Lapse: kernel chain + kpatch by the PSFree/Lapse authors (see file headers)
- Bundle repackaging: WebKitty / Feyzee61 ps4jb

## Payloads used with this chain

- `bin/goldhen_9xx.bin` — GoldHEN 2.4b18 build for the 9.xx firmware family,
  from WebKitty (`includes/payloads/HEN/goldhen_v2.4b18.9.bin`), sha256
  `ab1849d66816a9f4a3d155b06b51cdc5eb07a7fc5bd4333c90e3af74f802b2b2`.
  GoldHEN is by SiSTRo; redistributed here as every public host does.
- `bin/hen_legacy.bin` — ps4-hen (multi-firmware HEN with `/data/hen`
  installer and its own internal firmware check), from WebKitty
  (`includes/payloads/HEN/PS4HEN.bin`), sha256
  `2de1daf69b84906ce0ef18a1d5a37c96b5ee37bd9d8d28027512e4789948a134`.
