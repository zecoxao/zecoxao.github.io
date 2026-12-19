// In-process payload sender for GitHub Pages (HTTPS).
//
// Problem: PS5 WebKit blocks the payload menu's fetch('http://127.0.0.1:9021')
// as mixed content on an HTTPS page, so the browser can't talk to elfldr.
// Solution (same idea as zecoxao's bagagwa): don't use the browser. After the
// jailbreak we own syscalls, so open a real socket to elfldr from the exploited
// process and send it the request ourselves. No browser fetch => no mixed
// content. elfldr here is the HTTP/`GET /x?uri=` variant and links libSceHttp
// with sceHttpsSetSslCallback, so it fetches the HTTPS payload URL itself.

// FreeBSD/PS5 syscalls. 'number' return => JS int (negative on error).
const _socket     = new NativeFunction(0x61, 'number'); // socket
const _connect    = new NativeFunction(0x62, 'number'); // connect
const _write      = new NativeFunction(0x04, 'number'); // write
const _read       = new NativeFunction(0x03, 'number'); // read
const _close      = new NativeFunction(0x06, 'number'); // close
const _setsockopt = new NativeFunction(0x69, 'number'); // setsockopt

const SND_AF_INET = 2;
const SND_SOCK_STREAM = 1;
const SND_SOL_SOCKET = 0xffff;
const SND_SO_RCVTIMEO = 0x1006;
const SND_SO_SNDTIMEO = 0x1005;
const ELFLDR_PORT = 9021;

// base path of this deployment, e.g. "/bagagwakot/" from "/bagagwakot/wobkot/".
function sender_base() {
  const parts = location.pathname.split('/'); // ["","bagagwakot","wobkot",...]
  return parts.length >= 2 && parts[1] ? '/' + parts[1] + '/' : '/';
}

function sender_build_sockaddr() {
  const [buf, ptr] = mem.alloc(0x10, true); // zero-initialised ArrayBuffer
  const dv = new DataView(buf);
  dv.setUint8(0, 0x10);                 // sin_len
  dv.setUint8(1, SND_AF_INET);          // sin_family = AF_INET
  dv.setUint16(2, ELFLDR_PORT, false);  // sin_port, network (big-endian) order = htons
  dv.setUint32(4, 0x7f000001, false);   // sin_addr 127.0.0.1, network order
  // bytes 8..15 already zero
  return ptr;
}

function sender_set_timeout(sock, optname, secs) {
  // struct timeval { long tv_sec; long tv_usec; } = 16 bytes on 64-bit
  const [tvbuf, tvptr] = mem.alloc(0x10, true);
  new DataView(tvbuf).setUint32(0, secs, true); // tv_sec low (secs < 2^32)
  _setsockopt.invoke(sock, SND_SOL_SOCKET, optname, tvptr, 0x10);
}

// Ask elfldr (127.0.0.1:9021) to fetch+run a payload by URL, over a syscall
// socket. Returns the HTTP status line elfldr sent back (or a short note).
window.__sendPayloadInProc = function (fileName) {
  const uri = location.origin + sender_base() + 'payloads/payloads/' + encodeURIComponent(fileName);
  const req =
    'GET /x?uri=' + encodeURIComponent(uri) + ' HTTP/1.1\r\n' +
    'Host: 127.0.0.1:' + ELFLDR_PORT + '\r\n' +
    'Accept: */*\r\n' +
    'Connection: close\r\n\r\n';

  const sock = _socket.invoke(SND_AF_INET, SND_SOCK_STREAM, 0);
  if (sock <= 0) throw new Error('socket() failed (' + sock + ')');

  try {
    // Don't hang the page forever if elfldr stalls fetching a big ELF.
    sender_set_timeout(sock, SND_SO_SNDTIMEO, 15);
    sender_set_timeout(sock, SND_SO_RCVTIMEO, 60);

    const addr = sender_build_sockaddr();
    const rv = _connect.invoke(sock, addr, 0x10);
    if (rv < 0) throw new Error('connect 127.0.0.1:' + ELFLDR_PORT + ' failed (' + rv +
      ') — is elfldr running?');

    // Request is small ASCII; a single write is enough, but loop to be safe.
    let off = 0;
    while (off < req.length) {
      const chunk = off === 0 ? req : req.slice(off);
      const w = _write.invoke(sock, chunk, chunk.length);
      if (w <= 0) throw new Error('write failed after ' + off + ' bytes (' + w + ')');
      off += w;
    }

    // Read the status line elfldr returns once it has loaded (or failed) the ELF.
    const [rbuf, rptr] = mem.alloc(0x200, true);
    const n = _read.invoke(sock, rptr, 0x1ff);
    if (n <= 0) return 'sent (no response; elfldr may still be loading)';
    let resp = '';
    const rv8 = new Uint8Array(rbuf);
    for (let i = 0; i < n && rv8[i] !== 0x0d && rv8[i] !== 0x0a; i++) resp += String.fromCharCode(rv8[i]);
    return resp || 'sent';
  } finally {
    _close.invoke(sock);
  }
};

// ---- Minimal payload menu rendered on the wobkot page itself ----
async function sender_main() {
  if (typeof fn === 'undefined' || typeof mem === 'undefined') {
    logger.error('payload menu: exploit primitives are not available');
    return;
  }
  fn.connect = fn.connect || _connect; // expose for parity/debug

  const base = sender_base();
  let rows = [];
  try {
    const res = await fetch(base + 'payloads/payload_map.js', { cache: 'no-store' });
    const src = await res.text();
    const map = new Function(src + '; return payload_map;')();
    const m = navigator.userAgent.match(/PlayStation 5\/([\d.]+)/);
    const fw = m ? m[1] : null;
    rows = (map || []).filter(p => p && p.fileName && !p.customAction)
      .filter(p => !p.supportedFirmwares || !fw ||
        p.supportedFirmwares.some(x => fw.indexOf(x) === 0));
  } catch (e) {
    logger.error('payload menu: could not load payload_map.js (' + e + ')');
    return;
  }

  const host = document.createElement('div');
  host.id = 'payload-menu';
  host.style.cssText =
    'position:fixed;inset:0;z-index:10;overflow:auto;padding:16px;' +
    'background:#0a0a0c;color:#e8e8ec;font-family:-apple-system,Segoe UI,Arial,sans-serif;';
  const h = document.createElement('h2');
  h.textContent = 'Payloads — jailbroken (in-process sender)';
  h.style.cssText = 'margin:4px 0 2px;font-size:1.3em;';
  const status = document.createElement('div');
  status.id = 'payload-status';
  status.textContent = rows.length + ' payloads · sent via syscall socket to 127.0.0.1:9021';
  status.style.cssText = 'color:#8a8a98;margin-bottom:12px;font-size:13px;';
  const grid = document.createElement('div');
  grid.style.cssText =
    'display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:10px;';
  host.append(h, status, grid);

  for (const p of rows) {
    const b = document.createElement('a');
    b.href = '#';
    b.tabIndex = 0;
    b.style.cssText =
      'display:block;background:#131316;border:1px solid #1e1e24;border-radius:12px;' +
      'color:#e8e8ec;padding:14px 16px;text-decoration:none;outline:none;';
    const t = document.createElement('div'); t.textContent = p.displayTitle || p.fileName;
    t.style.cssText = 'font-weight:600;font-size:15px;';
    const d = document.createElement('div'); d.textContent = p.description || '';
    d.style.cssText = 'color:#8a8a98;font-size:13px;margin:5px 0;';
    const i = document.createElement('div'); i.textContent = 'v' + (p.version || '?') + ' · ' + (p.author || '');
    i.style.cssText = 'color:#7c6aef;font-size:12px;';
    b.append(t, d, i);
    const go = (ev) => {
      if (ev && ev.preventDefault) ev.preventDefault();
      b.style.borderColor = '#7c6aef';
      status.textContent = (p.displayTitle || p.fileName) + ': sending…';
      // Defer so the status paint lands before the (blocking) syscalls run.
      setTimeout(() => {
        try {
          const r = window.__sendPayloadInProc(p.fileName);
          b.style.borderColor = '#34d399';
          status.textContent = (p.displayTitle || p.fileName) + ': ' + r;
        } catch (e) {
          b.style.borderColor = '#f87171';
          status.textContent = (p.displayTitle || p.fileName) + ': ' + ((e && e.message) || e);
        }
      }, 30);
    };
    b.addEventListener('click', go);
    b.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') go(ev); });
    grid.appendChild(b);
  }

  document.body.appendChild(host);
  logger.info('payload menu ready — ' + rows.length + ' payloads');
}
