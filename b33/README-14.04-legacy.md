# b33goldhen

**Static** host for PS4 firmware **14.04**: launch GoldHEN from the console
browser with a single button, with no PC and no local server.

This is the GitHub Pages version of `1404hen-main`: the 7-step sequence that
used to be driven by `serve_1404.py` through `/cmd` and `/result` now runs
entirely inside the page, in the same scope as the exploit primitive.

## How to use

1. Open this address in the PS4 browser:
   `https://b33goldhen.github.io/b33goldhen/`
2. Wait for the big button to change from **WAIT** to **JB**.
3. Press **JB** once.
4. Let the 7 steps run. When step 7 passes, HEN launches and SceShellUI
   restarts: the screen blinks and the page closes. This is the expected result.

Important rules:

- **One press per boot.** A second attempt in the same boot is not supported:
  cold boot the PS4.
- **Do not reload and do not go back** while the sequence is running.
- The PS4 needs internet access to download the page, scripts, and blobs from
  GitHub Pages.
- Only works on PS4 firmware **14.04**. It is not for PS5 and not for other PS4
  firmware versions.

## What the JB button does

The steps, order, and gates are the same as `JB_STAGES` in `serve_1404.py` /
`README-1404.md`:

| # | step | source / command | gate in the console response |
|---|------|------------------|------------------------------|
| 1 | kernel chain + `.text` patches | `stages/01_fire_bh.js` | `"JLE":true` and `"bad":0,"sy_call":true` |
| 2 | safe-exit gate | `JSON.stringify({safe:…, verdict:…})` | `"verdict":"SAFE-TO-DIE"` |
| 3 | HEN loader | `stages/02_hen_def.js` | `H4 ready` |
| 4 | payload allowlist | `H4.load()` | `"passed":true` |
| 5 | map RWX + copy | `H4.mapit()` | `"spotBad":0` |
| 6 | byte read-back | `H4.check()` | `"ready":true` |
| 7 | launch | `H4.go('LAUNCH')` | `"started":true` |

If a gate is missing from the response, the runner stops and shows the detail
in the status line; subsequent steps are not executed.

## Differences from `1404hen-main`

- `index.html`: new interface with the JB button, progress bar, 7-step
  checklist, engine state, and live log. ES5 UI and old-WebKit-friendly CSS;
  no external dependencies.
- `chain_afunix.js`:
  - added the local static runner (`window.__B33Run`) just before the old REPL
    branch; it uses `fetch` for the two stages, `eval` in the same scope as the
    primitive, and the same gates as the server;
  - `post()` no longer sends logs to `/t` (which does not exist on GitHub Pages);
  - the bootstrap and the primitive were not rewritten.
- `stages/01_fire_bh.js`: `CK()` still increments the counter, performs no
  network XHR, and now mirrors each checkpoint into the page log (`S1-...`)
  and `window.__B33_LAST_CK`, so a failure inside step 1 reports the last
  checkpoint reached. The three 8 MB cache-eviction buffers now share one
  8 MB allocation instead of keeping 24 MB alive during step 1.
- `stages/02_hen_def.js`: the logging XHR to `/t` was removed and `URL4` is now
  relative (`patches/hen_1404_v2.bin`) so it works under the GitHub Pages
  subpath `/b33goldhen/`. `H4.load()` uses the payload that `index.html`
  preloads as an `ArrayBuffer` when the page arms, so it no longer builds a
  574 KB `responseText` string plus a second copy right after the fire stage;
  the synchronous XHR remains only as a fallback.
- Added `assets/site.css`, `assets/favicon.svg`, `404.html`, `.nojekyll`.
- `h.html` is an alias of the same page as `index.html`.

- `ps4_offsets.js`: `offsetsFor()` accepts the PS4 UA variants
  (`PlayStation 4 14.04`, `PlayStation(R)4`, `PlayStation®4`, `4/14.04`), and
  the chain now rejects any firmware other than `14.04` explicitly.
- `chain_afunix.js` logs the exact browser `UA` and stores it in
  `window.__B33_DETECT`; the top-level error state now reports the real engine
  error instead of a generic failure.
- `index.html` no longer labels every pre-arm engine error as "a PS4 on FW
  14.04 is required": it shows the actual engine state and adds a memory hint
  when the error looks like an allocation/OOM failure.
- The binary files (`patches/hen_1404_v2.bin`, `hen.bin`, `kpayload.bin`,
  `payload.bin`, `patches/1404patch.bin`) and the unmodified modules (`core.js`,
  `mem.js`, `int64.js`, `rpc_worker.js`) are byte-for-byte copies of the
  originals. `.gitattributes` disables line-ending conversion.

## Layout

```text
b33goldhen/
├── index.html                 # one-button host (new UI)
├── h.html                     # alias of index.html
├── 404.html
├── assets/
│   ├── site.css
│   └── favicon.svg
├── chain_afunix.js            # bootstrap + local static runner
├── core.js
├── mem.js
├── int64.js
├── ps4_offsets.js
├── rpc_worker.js
├── stages/
│   ├── 01_fire_bh.js
│   └── 02_hen_def.js
├── patches/
│   ├── hen_1404_v2.bin
│   └── 1404patch.bin
├── payload.bin
├── hen.bin
├── kpayload.bin
├── .gitattributes
├── .nojekyll
└── README.md
```

## Repository and GitHub Pages

- Repository: <https://github.com/B33goldhen/b33goldhen>
- Site: <https://b33goldhen.github.io/b33goldhen/>

GitHub Pages is configured with **Deploy from a branch → main / (root)**.
Everything is static: no workflow or server is needed, and `.nojekyll` avoids
Jekyll processing.

To publish a change, commit and push to `main`:

```bash
cd b33goldhen
git add .
git commit -m "update"
git push
```

### Cache and updates

GitHub Pages/CDN may cache files for a few minutes. The main asset URLs already
carry a version parameter (`?v=b33-5` for `chain_afunix.js`, `?v=b33-3` for
`stages/01_fire_bh.js`, `?v=b33-1` for `assets/site.css`, `?v=fw1404_02` for
`ps4_offsets.js`); if you modify `index.html`, `chain_afunix.js`, the stages,
`ps4_offsets.js`, or `core.js`, bump the corresponding version (e.g. `b33-6`)
to force the PS4 to download the new file.

## Test and status

- The page was tested in a desktop browser: layout, module loading, unsupported
  firmware message, and UI states.
- The static runner logic mirrors 1:1 the 7 commands and gates of the Python
  runner already completed successfully on hardware on 2026-12-05.
- **The first real launch from GitHub Pages on a PS4 14.04 has not been
  performed yet.** The original Python runner was also tested against a fake
  console (happy path and forced gate), not yet with a real button test. The
  first PS4 test must be done from a cold boot.

## Warnings

- Research and homebrew on your own console, at your own risk. Kernel patches
  can panic the console.
- The sequence leaves DMEM blocks and some VA allocated until reboot; this is
  normal in a HEN session.
- Nothing in `/data/hen`, `hen.ini`, plugins, or settings is deleted.
- Not affiliated with Sony.

## Credits

- **saudiD0s** — 14.04 exploit
- **Mansour** — [x.com/iiMansourrr](https://x.com/iiMansourrr)
- **SiSTRo** — [ko-fi.com/sistro/shop](https://ko-fi.com/sistro/shop)
- **GoldHEN** — [github.com/GoldHEN](https://github.com/GoldHEN/)
- **Scene-Collective/ps4-hen** — [github.com/Scene-Collective/ps4-hen](https://github.com/Scene-Collective/ps4-hen/tree/main)

Thanks to everyone who contributed to and supported the project.
