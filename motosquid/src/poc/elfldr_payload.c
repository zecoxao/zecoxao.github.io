/*
 * elfldr — Persistent ELF loader daemon for PS5 14.00
 *
 * After MarHEN jailbreak hits, this payload:
 * 1. Shows "MarHEN: Loader Active on :9020" notification
 * 2. Listens on TCP port 9020
 * 3. Loop: recv ELF size (4 bytes LE) -> recv ELF data -> parse -> mmap RWX -> execute -> send result (8 bytes)
 * 4. Each received ELF runs with full jailbreak privileges (same process)
 *
 * PC side:  python send_payload.py <payload.elf> [ps5_ip]
 */

typedef unsigned long      u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;
typedef long               i64;
typedef int                i32;

/* must match probe730's ctx layout */
struct hb_ctx {
  u64 magic;
  u64 out;
  u64 magic_out;
  u64 syscall_wrapper;
  u64 notify_fn;
  u64 req;
  u64 expected_pid;
  u64 pid_ret;
  u64 notify_ret;
  u64 limit;
  u64 sum;
  u64 expected_sum;
};

/* syscall wrapper: takes (wrapper_fn, syscall_num) */
__attribute__((naked)) u64 sys0(u64 fn, u64 id) {
  __asm__ volatile("mov %rsi,%rax\n\tjmp *%rdi");
}
__attribute__((naked)) u64 sys1(u64 fn, u64 id, u64 a1) {
  __asm__ volatile("mov %rdx,%rdi\n\tmov %rsi,%rax\n\tjmp *%r10");
}

/* general syscall: up to 6 args */
static u64 sc(struct hb_ctx *c, u64 num, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
  /* build args on stack, call wrapper with rax=num */
  register u64 r10 __asm__("r10") = c->syscall_wrapper;
  register u64 rax __asm__("rax") = num;
  register u64 rdi __asm__("rdi") = a1;
  register u64 rsi __asm__("rsi") = a2;
  register u64 rdx __asm__("rdx") = a3;
  register u64 rcx __asm__("rcx") = a4;
  register u64 r8  __asm__("r8")  = a5;
  register u64 r9  __asm__("r9")  = a6;
  u64 ret;
  __asm__ volatile(
    "call *%[fn]"
    : "=a"(ret)
    : [fn] "r"(r10), "a"(rax), "D"(rdi), "S"(rsi), "d"(rdx), "c"(rcx), "r"(r8), "r"(r9)
    : "memory", "r11"
  );
  return ret;
}

/* simplified syscall helpers */
#define SYS_read       3
#define SYS_write      4
#define SYS_close      6
#define SYS_mmap       477
#define SYS_munmap     73
#define SYS_socket     97
#define SYS_bind       104
#define SYS_listen     106
#define SYS_accept     30
#define SYS_setsockopt 105
#define SYS_getpid     20
#define SYS_nanosleep  240

#define AF_INET    2
#define SOCK_STREAM 1
#define SOL_SOCKET  0xffff
#define SO_REUSEADDR 4

#define PROT_READ  1
#define PROT_WRITE 2
#define PROT_EXEC  4
#define MAP_ANON   0x1000
#define MAP_PRIVATE 2

#define ELFLDR_PORT 9020
#define MAX_ELF_SIZE (256 * 1024)  /* 256 KB max payload */

struct sockaddr_in {
  u8  sin_len;
  u8  sin_family;
  u16 sin_port;
  u32 sin_addr;
  u8  sin_zero[8];
};

static void notify(struct hb_ctx *c, const char *msg) {
  /* reuse the req buffer for notification */
  u8 *r = (u8 *)c->req;
  /* clear first 0x430 bytes */
  for (int i = 0; i < 0x430; i++) r[i] = 0;
  *(u32 *)(r + 0x10) = (u32)-1;
  *(u32 *)(r + 0x2c) = 1;
  /* copy message */
  const char *s = msg;
  u8 *d = r + 0x2d;
  while (*s) *d++ = *s++;
  *d = 0;
  /* icon */
  const char *icon = "cxml://psnotification/tex_icon_system";
  d = r + 0x42d;
  s = icon;
  while (*s) *d++ = *s++;
  *d = 0;
  ((u64 (*)(u64,u64,u64,u64))c->notify_fn)(0, (u64)r, 0xc30, 0);
}

/* recv exactly n bytes */
static i64 recv_all(struct hb_ctx *c, i32 fd, u8 *buf, u64 n) {
  u64 got = 0;
  while (got < n) {
    i64 r = (i64)sc(c, SYS_read, fd, (u64)(buf + got), n - got, 0, 0, 0);
    if (r <= 0) return -1;
    got += r;
  }
  return (i64)got;
}

/* send exactly n bytes */
static i64 send_all(struct hb_ctx *c, i32 fd, const u8 *buf, u64 n) {
  u64 sent = 0;
  while (sent < n) {
    i64 r = (i64)sc(c, SYS_write, fd, (u64)(buf + sent), n - sent, 0, 0, 0);
    if (r <= 0) return -1;
    sent += r;
  }
  return (i64)sent;
}

/* minimal ELF64 parser + executor */
static u64 load_and_run(struct hb_ctx *c, u8 *elf, u64 size) {
  /* validate ELF magic */
  if (size < 64) return 0xBAD00001;
  if (elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') return 0xBAD00002;
  if (elf[4] != 2) return 0xBAD00003; /* 64-bit */
  if (elf[0x12] != 0x3e) return 0xBAD00004; /* x86-64 */

  u64 entry = *(u64 *)(elf + 0x18);
  u64 phoff = *(u64 *)(elf + 0x20);
  u16 phnum = *(u16 *)(elf + 0x38);
  u16 phentsz = *(u16 *)(elf + 0x36);

  if (phnum == 0 || entry >= size) return 0xBAD00005;

  /* find first PT_LOAD */
  u64 vaddr = 0, filesz = 0, memsz = 0, offset = 0;
  int found = 0;
  for (int i = 0; i < phnum; i++) {
    u8 *ph = elf + phoff + i * phentsz;
    u32 ptype = *(u32 *)ph;
    if (ptype == 1) { /* PT_LOAD */
      offset = *(u64 *)(ph + 8);
      vaddr  = *(u64 *)(ph + 16);
      filesz = *(u64 *)(ph + 32);
      memsz  = *(u64 *)(ph + 40);
      found = 1;
      break;
    }
  }
  if (!found) return 0xBAD00006;
  if (memsz > MAX_ELF_SIZE) return 0xBAD00007;

  /* round up to page */
  u64 alloc = (memsz + 0xfff) & ~0xfffUL;

  /* mmap RWX */
  u64 base = sc(c, SYS_mmap, 0, alloc, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANON|MAP_PRIVATE, -1, 0);
  if ((i64)base <= 0) return 0xBAD00008;

  /* copy segment */
  u8 *dst = (u8 *)base;
  u8 *src = elf + offset;
  for (u64 i = 0; i < filesz; i++) dst[i] = src[i];
  /* zero remainder */
  for (u64 i = filesz; i < memsz; i++) dst[i] = 0;

  /* call entry with ctx */
  u64 (*ep)(struct hb_ctx *) = (u64 (*)(struct hb_ctx *))(base + entry - vaddr);
  u64 result = ep(c);

  /* unmap */
  sc(c, SYS_munmap, base, alloc, 0, 0, 0, 0);

  return result;
}

__attribute__((section(".text.entry"), used))
u64 hb_payload(struct hb_ctx *c) {
  /* notification */
  notify(c, "MarHEN: Loader on :9020");

  /* create listening socket */
  i32 sfd = (i32)sc(c, SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
  if (sfd < 0) return 0xDEAD0001;

  /* SO_REUSEADDR */
  u32 one = 1;
  sc(c, SYS_setsockopt, sfd, SOL_SOCKET, SO_REUSEADDR, (u64)&one, 4, 0);

  /* bind */
  struct sockaddr_in addr;
  for (int i = 0; i < 16; i++) ((u8*)&addr)[i] = 0;
  addr.sin_len = 16;
  addr.sin_family = AF_INET;
  addr.sin_port = ((ELFLDR_PORT >> 8) & 0xff) | ((ELFLDR_PORT & 0xff) << 8); /* htons */
  addr.sin_addr = 0; /* INADDR_ANY */
  i32 br = (i32)sc(c, SYS_bind, sfd, (u64)&addr, 16, 0, 0, 0);
  if (br < 0) { sc(c, SYS_close, sfd, 0, 0, 0, 0, 0); return 0xDEAD0002; }

  /* listen */
  sc(c, SYS_listen, sfd, 5, 0, 0, 0, 0);

  /* alloc recv buffer (256 KB) */
  u8 *buf = (u8 *)sc(c, SYS_mmap, 0, MAX_ELF_SIZE, PROT_READ|PROT_WRITE, MAP_ANON|MAP_PRIVATE, -1, 0);
  if ((i64)buf <= 0) { sc(c, SYS_close, sfd, 0, 0, 0, 0, 0); return 0xDEAD0003; }

  /* accept loop */
  u64 payloads_run = 0;
  while (1) {
    i32 cfd = (i32)sc(c, SYS_accept, sfd, 0, 0, 0, 0, 0);
    if (cfd < 0) continue;

    /* protocol: recv 4 bytes (LE u32 size), then size bytes (ELF), exec, send 8 bytes (LE u64 result) */
    u32 elf_size = 0;
    if (recv_all(c, cfd, (u8 *)&elf_size, 4) != 4) {
      sc(c, SYS_close, cfd, 0, 0, 0, 0, 0);
      continue;
    }

    if (elf_size == 0 || elf_size > MAX_ELF_SIZE) {
      u64 err = 0xBAD05127UL;
      send_all(c, cfd, (u8 *)&err, 8);
      sc(c, SYS_close, cfd, 0, 0, 0, 0, 0);
      continue;
    }

    if (recv_all(c, cfd, buf, elf_size) != (i64)elf_size) {
      sc(c, SYS_close, cfd, 0, 0, 0, 0, 0);
      continue;
    }

    /* load and execute */
    u64 result = load_and_run(c, buf, elf_size);
    payloads_run++;

    /* send result back */
    send_all(c, cfd, (u8 *)&result, 8);

    sc(c, SYS_close, cfd, 0, 0, 0, 0, 0);
  }

  /* never reached */
  return 0x4c4452; /* "LDR" */
}
