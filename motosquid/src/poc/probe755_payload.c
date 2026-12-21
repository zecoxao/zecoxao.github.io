typedef unsigned long u64;
typedef unsigned char u8;
typedef unsigned int u32;
extern u64 sceKernelSendNotificationRequest(u64 device, u64 req, u64 size, u64 blocking);
extern u64 getpid(void);
extern void *malloc(u64 size);
extern void free(void *p);
extern void *memset(void *s, int c, u64 n);
extern void *memcpy(void *dst, const void *src, u64 n);
extern u64 strlen(const char *s);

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
  u64 reloc_val;
  u64 errno_ret;
  u64 malloc_ptr;
  u64 strlen_ret;
  u64 mem_ok;
  u64 getpid_ret;
};

__attribute__((naked)) u64 hb_call_sys(u64 fn, u64 id) {
  __asm__ volatile(
    "mov %rsi, %rax\n\t"
    "jmp *%rdi\n\t"
  );
}

static volatile u64 g_bss[4];
static u64 g_seed = 0x12345678UL;
static u64 * volatile g_seed_ptr = &g_seed;
static u64 hb_add(u64 a, u64 b) { return a + b; }
static u64 (* volatile g_add_ptr)(u64, u64) = hb_add;

__attribute__((section(".text.entry"), used))
u64 hb_payload(struct hb_ctx *c) {
  volatile u64 *out = (volatile u64 *)c->out;
  *out = c->magic;
  volatile u64 n = c->limit;
  u64 acc = 0;
  for (u64 i = 1; i <= n; i++) acc += i;
  c->sum = acc;
  u64 pid = hb_call_sys(c->syscall_wrapper, 20);
  c->pid_ret = pid;
  u64 gp = getpid();
  c->getpid_ret = gp;

  u8 *buf = (u8 *)malloc(64);
  c->malloc_ptr = (u64)buf;
  u64 mem_ok = 0;
  u64 slen = 0;
  if (buf) {
    memset(buf, 0x41, 64);
    memcpy(buf, "FORGE", 6);
    slen = strlen((const char *)buf);
    mem_ok = (buf[0] == 'F' && buf[4] == 'E' && buf[5] == 0 && buf[63] == 0x41) ? 1 : 0;
    free(buf);
  }
  c->strlen_ret = slen;
  c->mem_ok = mem_ok;

  u64 nr = sceKernelSendNotificationRequest(0, c->req, 0xc30, 0);
  c->notify_ret = nr;
  c->magic_out = *out;
  u64 rv = *g_seed_ptr;
  u64 av = g_add_ptr(rv, 1);
  c->reloc_val = av;
  c->errno_ret = 1;
  if (pid == c->expected_pid && gp == c->expected_pid && nr == 0 && acc == c->expected_sum &&
      c->magic_out == c->magic && rv == 0x12345678UL && av == 0x12345679UL &&
      g_bss[0] == 0 && g_bss[3] == 0 && c->malloc_ptr != 0 && slen == 5 && mem_ok == 1)
    return 0x484f4d45UL;
  return 0xdeadbeefUL;
}
