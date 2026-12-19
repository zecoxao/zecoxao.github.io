/* chain_psfree.js -- psfree (WebKit) + lapse (kernel) for PS4 7.00-9.60.
   Hand-off from js/jb.js (the offsets table has no rows below 10.01; the
   psfree bundle carries its own per-firmware offsets and embedded kpatch).

   The chain itself is js/psfree/bundle.js (vendored from ArabPixel/WebKitty,
   AGPL -- see js/psfree/NOTICE.md): a classic script with one entry point,
   doJailBreak(), which reads sessionStorage "payload_path" and, after the
   kernel is patched, loads that payload. Advertised in index.html:
   9.00, 9.03, 9.04, 9.50, 9.51, 9.60 (goldhen_9xx.bin / hen_legacy.bin).
   7.00-8.52 run the same chain via ?force=1 (unadvertised). */

(function () {
  "use strict";

  var params = new URLSearchParams(location.search || location.hash.slice(1));
  var SHOW_LOG = params.get("log") === "1";
  var outEl = document.getElementById("out");
  var stateEl = document.getElementById("state");
  var lines = [];
  var finished = false;

  if (SHOW_LOG && document.body) document.body.className = "log";

  function esc(t) {
    return String(t).replace(/&/g, "&amp;").replace(/</g, "&lt;");
  }

  function drawLines() {
    if (!(SHOW_LOG && outEl)) return;
    outEl.innerHTML = lines.map(function (l) {
      l = esc(l);
      var c = /FAIL|ERROR|THREW|Unsupported|not implemented|Failed/i.test(l)
        ? "bad"
        : /WARN|SKIP/i.test(l)
          ? "warn"
          : /\bOK\b|PASS|success|green|Achieved|patched|loaded/i.test(l)
            ? "ok"
            : "";
      return c ? '<span class="' + c + '">' + l + "</span>" : l;
    }).join("\n");
    outEl.scrollTop = outEl.scrollHeight;
  }

  function state(t) {
    if (SHOW_LOG && stateEl) {
      stateEl.textContent = t;
      stateEl.className = "";
    }
  }

  function finish(ok) {
    if (finished) return;
    finished = true;
    if (!document.body) return;
    if (SHOW_LOG) return;
    if (ok) {
      document.body.className = "done";
    } else {
      var msgEl = document.getElementById("msg");
      if (msgEl && window.grT) msgEl.textContent = window.grT("jb_failed");
      document.body.className = "fail";
    }
  }

  /* The bundle's kexSuccess() calls isPayloadElf() before it is defined
     inside WebKitty's utilities.js. We only ship .bin payloads, so the ELF
     branch (elfldr probe / send over9021) never runs: shim it to false and
     stub the rest so nothing throws if reached. */
  if (typeof window.isPayloadElf !== "function")
    window.isPayloadElf = function () { return false; };
  if (typeof window.probeElfLoader !== "function")
    window.probeElfLoader = function () { return Promise.resolve(false); };
  if (typeof window.Loadpayloadlocal !== "function")
    window.Loadpayloadlocal = function () { return Promise.resolve(); };
  if (typeof window.getPayloadName !== "function")
    window.getPayloadName = function (p) { return String(p || "payload"); };

  /* Firmware -> payload. 9.00-9.60 use WebKitty's tested pairing:
     goldhen_v2.4b18.9.bin (9.xx GoldHEN) / PS4HEN.bin (multi-fw HEN).
     Below 9.00 no verified GoldHEN build exists here, so the GoldHEN
     button falls back to the HEN payload and says so. */
  var fwM = /PlayStation\s+4[\/ ](\d+)\.(\d+)/.exec(navigator.userAgent || "");
  var fwNum = 0;
  if (fwM) {
    var minor = parseInt(fwM[2], 16).toString(16);
    if (minor.length < 2) minor = "0" + minor;
    fwNum = parseInt(fwM[1] + minor, 10);
  }
  var wantGoldhen = params.get("payload") === "goldhen"
    || (params.get("payload") == null && window.selectedPayload !== "hen");
  var payloadFile;
  if (fwNum >= 900) {
    payloadFile = wantGoldhen ? "bin/goldhen_9xx.bin" : "bin/hen_legacy.bin";
  } else {
    payloadFile = "bin/hen_legacy.bin";
  }
  try {
    sessionStorage.removeItem("binloader");
    sessionStorage.setItem("payload_path", payloadFile);
  } catch (eSess) {}

  /* bundle.js's window.log writes into #console; create it up front so even
     its own logging can never throw, then take over the function once the
     script is loaded so lines land in our log view. */
  var consoleEl = document.getElementById("console");
  if (!consoleEl) {
    consoleEl = document.createElement("div");
    consoleEl.id = "console";
    consoleEl.style.display = SHOW_LOG ? "block" : "none";
    if (SHOW_LOG) {
      consoleEl.style.cssText = "white-space:pre-wrap;font:12px/1.5 'Courier New',monospace;"
        + "background:#0a0a0a;border:1px solid #1a1a1a;padding:14px;height:calc(100vh - 110px);overflow:auto";
    }
    (document.getElementById("wrap") || document.body).appendChild(consoleEl);
  }

  function bridgeLog(msg) {
    msg = String(msg == null ? "" : msg).replace(/<[^>]+>/g, "");
    lines.push(msg);
    try { window.__grPsfreeLines = lines; } catch (eL) {}
    drawLines();
    if (/Unsupported platform|not implemented|Failed|error|THREW/i.test(msg))
      finish(false);
  }

  function jailbreakSuccess() {
    bridgeLog("kernel exploit succeeded; payload " + payloadFile + " loaded");
    finish(true);
  }
  window.jailbreakSuccess = jailbreakSuccess;

  state("loading psfree (7.00-9.60)...");
  bridgeLog("PSFREE-HANDOFF fw=" + (fwM ? fwM[1] + "." + fwM[2] : "?")
    + " payload=" + payloadFile
    + " (js/psfree/bundle.js, WebKit psfree + lapse kernel)");

  var script = document.createElement("script");
  script.src = "js/psfree/bundle.js";
  script.onload = function () {
    window.log = bridgeLog;      /* take over the bundle's logger */
    try {
      if (typeof window.doJailBreak === "function") {
        bridgeLog("PSFREE-RUN starting doJailBreak()");
        Promise.resolve(window.doJailBreak()).then(function () {
          /* doJailBreak resolves before the payload thread runs; success is
             reported through jailbreakSuccess(), failure through the log
             watcher in bridgeLog. Only give up if nothing ever reported. */
          setTimeout(function () {
            if (!finished && !/payload/i.test(lines[lines.length - 1] || ""))
              finish(false);
          }, 300000);
        }, function (err) {
          bridgeLog("PSFREE-EXC " + err);
          finish(false);
        });
      } else {
        bridgeLog("PSFREE-FAIL doJailBreak not defined in bundle.js");
        finish(false);
      }
    } catch (eRun) {
      bridgeLog("PSFREE-EXC " + eRun);
      finish(false);
    }
  };
  script.onerror = function () {
    bridgeLog("PSFREE-FAIL js/psfree/bundle.js failed to load");
    finish(false);
  };
  document.head.appendChild(script);
})();
