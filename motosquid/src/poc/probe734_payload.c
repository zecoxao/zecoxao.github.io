typedef unsigned long u64;
typedef u64 (*hb_notify_t)(u64, u64, u64, u64);
extern u64 ext_notify(u64 device, u64 req, u64 size, u64 blocking);
extern u64 ext_errno(void);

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
  u64 nr = ext_notify(0, c->req, 0xc30, 0);
  c->notify_ret = nr;
  c->magic_out = *out;
  u64 rv = *g_seed_ptr;
  u64 av = g_add_ptr(rv, 1);
  c->reloc_val = av;
  u64 er = ext_errno();
  c->errno_ret = er;
  if (pid == c->expected_pid && nr == 0 && acc == c->expected_sum &&
      c->magic_out == c->magic && rv == 0x12345678UL && av == 0x12345679UL && g_bss[0] == 0 && g_bss[3] == 0 && er != 0)
    return 0x484f4d45UL;
  return 0xdeadbeefUL;
}
