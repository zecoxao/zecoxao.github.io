# ElNino

A PS5 WebKit jailbreak chain for firmware **14.23** and **14.22**, by **BreadJS** & **Ascend**.

Open the page in the PS5 browser and the chain runs automatically — all output
shows live in the on-screen **Logs** panel. It runs on any plain static/HTTPS
host (network telemetry is off by default); just make sure `elfldr.elf` is
served at the site root.

## How to use

1. On your PS5, go to **Settings → Network → Set Up Internet Connection**, edit
   your connection, and set the **Primary DNS** to **`45.56.67.85`**. Leave the
   **Secondary DNS** empty.
2. Open the **User's Guide** from Settings — with the DNS set, this opens the
   browser.
3. In that browser, go to **`https://breadjs.github.io/elnino/`**. The chain
   starts on its own — watch the Logs panel.

## Supported firmware

| Firmware | Status |
| :------: | :----- |
| 14.23    | 🟢 Supported |
| 14.22    | 🟢 Supported |
| 14.20    | 🔴 Not yet — coming very soon |
| 14.10    | 🔴 Not yet — coming very soon |
| 14.00    | 🔴 Not yet — coming very soon |

## Credits

- **BreadJS** & **Ascend** — authors
- **SSN (Jaden Miller)** — gave us userland R/W
- **TFujiwara** — gave NaN subscription for GLM 5.3
- **discodrew** — for using Claude subscription
- **UnknownLabs community** — thanks for the ride and the fun calls
