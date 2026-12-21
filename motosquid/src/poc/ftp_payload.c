/*
 * MarHEN FTP Server — PS5 14.00 Freestanding ELF Payload
 *
 * Minimal FTP server on port 2121. Runs after jailbreak (root, unjailed,
 * rootvnode escaped). Connect with any FTP client to browse/download the
 * full PS5 filesystem.
 *
 * Entry: hb_payload(ctx) with rdi = pointer to ftp_ctx.
 * Uses syscalls through ctx->syscall_wrapper (libkernel stub).
 *
 * Compile: clang -target x86_64-unknown-freebsd -ffreestanding -nostdlib
 *          -Wl,--no-dynamic-linker -o ftp.elf ftp_payload.c
 */

typedef unsigned long      u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;
typedef long               s64;
typedef int                s32;

/* ------------------------------------------------------------------ */
/*  Syscall wrappers                                                   */
/* ------------------------------------------------------------------ */

__attribute__((naked)) u64 sys0(u64 wrapper, u64 id) {
  __asm__ volatile(
    "mov  %rdi, %r10\n\t"
    "mov  %rsi, %rax\n\t"
    "xor  %edi, %edi\n\t"
    "xor  %esi, %esi\n\t"
    "jmp  *%r10\n\t"
  );
}

__attribute__((naked)) u64 sys3(u64 wrapper, u64 id,
                                u64 a1, u64 a2, u64 a3) {
  __asm__ volatile(
    "mov  %rdi, %r10\n\t"
    "mov  %rsi, %rax\n\t"
    "mov  %rdx, %rdi\n\t"
    "mov  %rcx, %rsi\n\t"
    "mov  %r8,  %rdx\n\t"
    "jmp  *%r10\n\t"
  );
}

__attribute__((naked)) u64 sys4(u64 wrapper, u64 id,
                                u64 a1, u64 a2, u64 a3, u64 a4) {
  __asm__ volatile(
    "mov  %rdi, %r10\n\t"
    "mov  %rsi, %rax\n\t"
    "mov  %rdx, %rdi\n\t"
    "mov  %rcx, %rsi\n\t"
    "mov  %r8,  %rdx\n\t"
    "mov  %r9,  %rcx\n\t"
    "jmp  *%r10\n\t"
  );
}

/* 6-arg syscall using stack args (sendto, recvfrom) */
__attribute__((naked)) u64 sys6(u64 wrapper, u64 id,
                                u64 a1, u64 a2, u64 a3,
                                u64 a4, u64 a5, u64 a6) {
  __asm__ volatile(
    "mov  %rdi, %r10\n\t"
    "mov  %rsi, %rax\n\t"
    "mov  %rdx, %rdi\n\t"
    "mov  %rcx, %rsi\n\t"
    "mov  %r8,  %rdx\n\t"
    "mov  %r9,  %rcx\n\t"
    "mov  16(%rsp), %r8\n\t"
    "mov  24(%rsp), %r9\n\t"
    "jmp  *%r10\n\t"
  );
}

/* ------------------------------------------------------------------ */
/*  Syscall numbers (FreeBSD / PS5)                                    */
/* ------------------------------------------------------------------ */

#define SYS_close       6
#define SYS_read        3
#define SYS_write       4
#define SYS_open        5
#define SYS_chdir       12
#define SYS_getpid      20
#define SYS_accept      30
#define SYS_socket      97
#define SYS_bind        104
#define SYS_listen      106
#define SYS_sendto      133
#define SYS_nanosleep   240
#define SYS_getdirentries 554

/* ------------------------------------------------------------------ */
/*  Minimal string helpers (no libc)                                   */
/* ------------------------------------------------------------------ */

static u32 ft_strlen(const char *s) {
  u32 n = 0;
  while (s[n]) n++;
  return n;
}

static void ft_memcpy(void *dst, const void *src, u32 n) {
  u8 *d = (u8 *)dst;
  const u8 *s = (const u8 *)src;
  for (u32 i = 0; i < n; i++) d[i] = s[i];
}

static void ft_memset(void *dst, u8 v, u32 n) {
  u8 *d = (u8 *)dst;
  for (u32 i = 0; i < n; i++) d[i] = v;
}

static int ft_strncmp(const char *a, const char *b, u32 n) {
  for (u32 i = 0; i < n; i++) {
    if (a[i] != b[i]) return (u8)a[i] - (u8)b[i];
    if (!a[i]) return 0;
  }
  return 0;
}

static char ft_toupper(char c) {
  return (c >= 'a' && c <= 'z') ? c - 32 : c;
}

static void ft_strupper(char *s, u32 n) {
  for (u32 i = 0; i < n; i++) s[i] = ft_toupper(s[i]);
}

static u32 ft_itoa(char *buf, u64 val) {
  if (val == 0) { buf[0] = '0'; return 1; }
  char tmp[20];
  u32 n = 0;
  while (val > 0) { tmp[n++] = '0' + (val % 10); val /= 10; }
  for (u32 i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
  return n;
}

/* ------------------------------------------------------------------ */
/*  Context (matches probe730's hb_ctx layout)                         */
/* ------------------------------------------------------------------ */

struct ftp_ctx {
  /* 0x00 */ u64 magic;
  /* 0x08 */ u64 out;
  /* 0x10 */ u64 magic_out;
  /* 0x18 */ u64 syscall_wrapper;
  /* 0x20 */ u64 notify_fn;
  /* 0x28 */ u64 req;
  /* 0x30 */ u64 expected_pid;
  /* 0x38 */ u64 pid_ret;
  /* 0x40 */ u64 notify_ret;
  /* 0x48 */ u64 limit;
  /* 0x50 */ u64 sum;
  /* 0x58 */ u64 expected_sum;
};

typedef u64 (*notify_fn_t)(u64, u64, u64, u64);

/* ------------------------------------------------------------------ */
/*  Shorthand syscall macros                                           */
/* ------------------------------------------------------------------ */

#define W  ctx->syscall_wrapper

#define do_socket(d,t,p)       sys3(W, SYS_socket, (d), (t), (p))
#define do_bind(fd,sa,len)     sys3(W, SYS_bind, (fd), (u64)(sa), (len))
#define do_listen(fd,bl)       sys3(W, SYS_listen, (fd), (bl), 0)
#define do_accept(fd,sa,len)   sys3(W, SYS_accept, (fd), (u64)(sa), (u64)(len))
#define do_close(fd)           sys3(W, SYS_close, (fd), 0, 0)
#define do_read(fd,buf,n)      sys3(W, SYS_read, (fd), (u64)(buf), (n))
#define do_write(fd,buf,n)     sys3(W, SYS_write, (fd), (u64)(buf), (n))
#define do_open(path,fl,md)    sys3(W, SYS_open, (u64)(path), (fl), (md))
#define do_chdir(path)         sys3(W, SYS_chdir, (u64)(path), 0, 0)
#define do_getdirentries(fd,b,n,bp) sys4(W, SYS_getdirentries, (fd),(u64)(b),(n),(u64)(bp))
#define do_getpid()            sys0(W, SYS_getpid)

/* O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_CREAT=0x200, O_TRUNC=0x400 */
#define O_RDONLY   0
#define O_WRONLY   1
#define O_CREAT    0x200
#define O_TRUNC    0x400

/* AF_INET=2, SOCK_STREAM=1 */
#define AF_INET    2
#define SOCK_STREAM 1

/* sockaddr_in (16 bytes) */
struct sockaddr_in {
  u8  sin_len;
  u8  sin_family;
  u16 sin_port;
  u32 sin_addr;
  u8  sin_zero[8];
};

/* FreeBSD dirent */
struct dirent {
  u32 d_fileno;
  u16 d_reclen;
  u8  d_type;
  u8  d_namlen;
  char d_name[256];
};

#define DT_DIR  4
#define DT_REG  8
#define DT_LNK  10

/* htons */
static u16 htons(u16 v) { return (v >> 8) | (v << 8); }

/* ------------------------------------------------------------------ */
/*  FTP send helpers                                                   */
/* ------------------------------------------------------------------ */

static void ftp_send(struct ftp_ctx *ctx, s64 fd, const char *msg) {
  u32 len = ft_strlen(msg);
  do_write((u64)fd, (u8 *)msg, len);
}

static void ftp_reply(struct ftp_ctx *ctx, s64 fd, const char *code, const char *msg) {
  char buf[512];
  u32 ci = 0;
  u32 clen = ft_strlen(code);
  u32 mlen = ft_strlen(msg);
  ft_memcpy(buf, code, clen); ci += clen;
  buf[ci++] = ' ';
  ft_memcpy(buf + ci, msg, mlen); ci += mlen;
  buf[ci++] = '\r';
  buf[ci++] = '\n';
  do_write((u64)fd, (u8 *)buf, ci);
}

/* ------------------------------------------------------------------ */
/*  FTP LIST command (directory listing)                                */
/* ------------------------------------------------------------------ */

static void ftp_list(struct ftp_ctx *ctx, s64 ctrl_fd, s64 data_fd, char *cwd) {
  s64 dfd = (s64)do_open(cwd, O_RDONLY, 0);
  if (dfd < 0) {
    ftp_reply(ctx, ctrl_fd, "550", "Failed to open directory.");
    return;
  }

  ftp_reply(ctx, ctrl_fd, "150", "Opening data connection for LIST.");

  char dbuf[4096];
  long basep = 0;
  s64 n;
  while ((n = (s64)do_getdirentries((u64)dfd, (u8 *)dbuf, sizeof(dbuf), &basep)) > 0) {
    s64 off = 0;
    while (off < n) {
      struct dirent *de = (struct dirent *)(dbuf + off);
      if (de->d_reclen == 0) break;

      char line[320];
      u32 li = 0;

      /* type prefix */
      if (de->d_type == DT_DIR)
        { ft_memcpy(line, "drwxr-xr-x 1 root root 0 Jan 1 00:00 ", 38); li = 38; }
      else
        { ft_memcpy(line, "-rw-r--r-- 1 root root 0 Jan 1 00:00 ", 38); li = 38; }

      /* name */
      u32 nl = de->d_namlen;
      if (nl > 255) nl = 255;
      ft_memcpy(line + li, de->d_name, nl); li += nl;
      line[li++] = '\r';
      line[li++] = '\n';

      do_write((u64)data_fd, (u8 *)line, li);
      off += de->d_reclen;
    }
  }

  do_close((u64)dfd);
  do_close((u64)data_fd);
  ftp_reply(ctx, ctrl_fd, "226", "Transfer complete.");
}

/* ------------------------------------------------------------------ */
/*  FTP RETR command (file download)                                   */
/* ------------------------------------------------------------------ */

static void ftp_retr(struct ftp_ctx *ctx, s64 ctrl_fd, s64 data_fd, const char *path) {
  s64 ffd = (s64)do_open(path, O_RDONLY, 0);
  if (ffd < 0) {
    ftp_reply(ctx, ctrl_fd, "550", "File not found.");
    return;
  }

  ftp_reply(ctx, ctrl_fd, "150", "Opening data connection for RETR.");

  char buf[4096];
  s64 n;
  while ((n = (s64)do_read((u64)ffd, (u8 *)buf, sizeof(buf))) > 0) {
    do_write((u64)data_fd, (u8 *)buf, (u64)n);
  }

  do_close((u64)ffd);
  do_close((u64)data_fd);
  ftp_reply(ctx, ctrl_fd, "226", "Transfer complete.");
}

/* ------------------------------------------------------------------ */
/*  FTP STOR command (file upload)                                     */
/* ------------------------------------------------------------------ */

static void ftp_stor(struct ftp_ctx *ctx, s64 ctrl_fd, s64 data_fd, const char *path) {
  s64 ffd = (s64)do_open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (ffd < 0) {
    ftp_reply(ctx, ctrl_fd, "550", "Cannot create file.");
    return;
  }

  ftp_reply(ctx, ctrl_fd, "150", "Opening data connection for STOR.");

  char buf[4096];
  s64 n;
  while ((n = (s64)do_read((u64)data_fd, (u8 *)buf, sizeof(buf))) > 0) {
    do_write((u64)ffd, (u8 *)buf, (u64)n);
  }

  do_close((u64)ffd);
  do_close((u64)data_fd);
  ftp_reply(ctx, ctrl_fd, "226", "Transfer complete.");
}

/* ------------------------------------------------------------------ */
/*  PASV: open passive data port                                       */
/* ------------------------------------------------------------------ */

static s64 ftp_pasv(struct ftp_ctx *ctx, s64 ctrl_fd, u16 *data_port) {
  s64 lfd = (s64)do_socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) return -1;

  /* bind to port 0 (kernel picks) or use a fixed range */
  static u16 pasv_port = 3000;
  pasv_port++;
  if (pasv_port > 3200) pasv_port = 3001;

  struct sockaddr_in sa;
  ft_memset(&sa, 0, sizeof(sa));
  sa.sin_len = sizeof(sa);
  sa.sin_family = AF_INET;
  sa.sin_port = htons(pasv_port);
  sa.sin_addr = 0; /* INADDR_ANY */

  if ((s64)do_bind((u64)lfd, &sa, sizeof(sa)) < 0) {
    do_close((u64)lfd);
    return -1;
  }

  do_listen((u64)lfd, 1);

  /* Reply: 227 Entering Passive Mode (0,0,0,0,p1,p2) */
  u8 p1 = (pasv_port >> 8) & 0xff;
  u8 p2 = pasv_port & 0xff;
  char resp[64];
  u32 ri = 0;
  ft_memcpy(resp, "227 Entering Passive Mode (0,0,0,0,", 35); ri = 35;
  ri += ft_itoa(resp + ri, p1);
  resp[ri++] = ',';
  ri += ft_itoa(resp + ri, p2);
  resp[ri++] = ')';
  resp[ri++] = '\r';
  resp[ri++] = '\n';
  do_write((u64)ctrl_fd, (u8 *)resp, ri);

  *data_port = pasv_port;

  /* Accept data connection */
  s64 dfd = (s64)do_accept((u64)lfd, 0, 0);
  do_close((u64)lfd);
  return dfd;
}

/* ------------------------------------------------------------------ */
/*  FTP session handler                                                */
/* ------------------------------------------------------------------ */

static void ftp_session(struct ftp_ctx *ctx, s64 ctrl_fd) {
  char cwd[256];
  cwd[0] = '/'; cwd[1] = 0;

  ftp_reply(ctx, ctrl_fd, "220", "MarHEN FTP Ready.");

  char cmdbuf[512];
  s64 data_fd = -1;
  u16 data_port = 0;

  for (;;) {
    ft_memset(cmdbuf, 0, sizeof(cmdbuf));
    s64 n = (s64)do_read((u64)ctrl_fd, (u8 *)cmdbuf, sizeof(cmdbuf) - 1);
    if (n <= 0) break;

    /* Strip trailing \r\n */
    while (n > 0 && (cmdbuf[n-1] == '\r' || cmdbuf[n-1] == '\n')) cmdbuf[--n] = 0;
    if (n == 0) continue;

    /* Extract command (first word, uppercase) */
    char cmd[8];
    ft_memset(cmd, 0, sizeof(cmd));
    u32 ci = 0;
    while (ci < 4 && ci < (u32)n && cmdbuf[ci] != ' ') {
      cmd[ci] = ft_toupper(cmdbuf[ci]);
      ci++;
    }
    /* Argument is after the space */
    char *arg = (ci < (u32)n && cmdbuf[ci] == ' ') ? cmdbuf + ci + 1 : "";

    if (ft_strncmp(cmd, "USER", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "230", "Login OK.");
    }
    else if (ft_strncmp(cmd, "PASS", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "230", "Login OK.");
    }
    else if (ft_strncmp(cmd, "SYST", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "215", "UNIX Type: L8");
    }
    else if (ft_strncmp(cmd, "FEAT", 4) == 0) {
      ftp_send(ctx, ctrl_fd, "211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n");
    }
    else if (ft_strncmp(cmd, "PWD", 3) == 0) {
      char resp[300];
      u32 ri = 0;
      ft_memcpy(resp, "257 \"", 5); ri = 5;
      u32 cwdlen = ft_strlen(cwd);
      ft_memcpy(resp + ri, cwd, cwdlen); ri += cwdlen;
      ft_memcpy(resp + ri, "\"\r\n", 3); ri += 3;
      do_write((u64)ctrl_fd, (u8 *)resp, ri);
    }
    else if (ft_strncmp(cmd, "CWD", 3) == 0) {
      if (arg[0] == '/') {
        u32 al = ft_strlen(arg);
        if (al >= sizeof(cwd)) al = sizeof(cwd) - 1;
        ft_memcpy(cwd, arg, al);
        cwd[al] = 0;
      } else {
        /* relative path: append to cwd */
        u32 cwdl = ft_strlen(cwd);
        if (cwdl > 0 && cwd[cwdl-1] != '/') { cwd[cwdl++] = '/'; }
        u32 al = ft_strlen(arg);
        if (cwdl + al >= sizeof(cwd)) al = sizeof(cwd) - cwdl - 1;
        ft_memcpy(cwd + cwdl, arg, al);
        cwd[cwdl + al] = 0;
      }
      if ((s64)do_chdir(cwd) >= 0) {
        ftp_reply(ctx, ctrl_fd, "250", "Directory changed.");
      } else {
        ftp_reply(ctx, ctrl_fd, "550", "Failed to change directory.");
        cwd[0] = '/'; cwd[1] = 0;
      }
    }
    else if (ft_strncmp(cmd, "CDUP", 4) == 0) {
      /* go up one level */
      u32 cwdl = ft_strlen(cwd);
      if (cwdl > 1) {
        cwdl--;
        while (cwdl > 0 && cwd[cwdl] != '/') cwdl--;
        if (cwdl == 0) cwdl = 1;
        cwd[cwdl] = 0;
      }
      do_chdir(cwd);
      ftp_reply(ctx, ctrl_fd, "250", "Directory changed.");
    }
    else if (ft_strncmp(cmd, "TYPE", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "200", "Type set to I.");
    }
    else if (ft_strncmp(cmd, "PASV", 4) == 0) {
      data_fd = ftp_pasv(ctx, ctrl_fd, &data_port);
    }
    else if (ft_strncmp(cmd, "LIST", 4) == 0) {
      if (data_fd < 0) {
        ftp_reply(ctx, ctrl_fd, "425", "Use PASV first.");
      } else {
        char *lpath = (arg[0]) ? arg : cwd;
        ftp_list(ctx, ctrl_fd, data_fd, lpath);
        data_fd = -1;
      }
    }
    else if (ft_strncmp(cmd, "RETR", 4) == 0) {
      if (data_fd < 0) {
        ftp_reply(ctx, ctrl_fd, "425", "Use PASV first.");
      } else {
        ftp_retr(ctx, ctrl_fd, data_fd, arg);
        data_fd = -1;
      }
    }
    else if (ft_strncmp(cmd, "STOR", 4) == 0) {
      if (data_fd < 0) {
        ftp_reply(ctx, ctrl_fd, "425", "Use PASV first.");
      } else {
        ftp_stor(ctx, ctrl_fd, data_fd, arg);
        data_fd = -1;
      }
    }
    else if (ft_strncmp(cmd, "SIZE", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "550", "SIZE not supported.");
    }
    else if (ft_strncmp(cmd, "NOOP", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "200", "OK.");
    }
    else if (ft_strncmp(cmd, "QUIT", 4) == 0) {
      ftp_reply(ctx, ctrl_fd, "221", "Goodbye.");
      break;
    }
    else {
      ftp_reply(ctx, ctrl_fd, "502", "Command not implemented.");
    }
  }

  do_close((u64)ctrl_fd);
}

/* ------------------------------------------------------------------ */
/*  Entry point                                                        */
/* ------------------------------------------------------------------ */

__attribute__((section(".text.entry"), used))
u64 hb_payload(struct ftp_ctx *ctx) {
  /* Notify: FTP starting */
  if (ctx->notify_fn && ctx->req) {
    /* Overwrite the notification text with our FTP message */
    char *msg = (char *)(ctx->req + 0x2d);
    const char ftpmsg[] = "MarHEN: FTP on :2121";
    ft_memcpy(msg, ftpmsg, sizeof(ftpmsg));
    ((notify_fn_t)ctx->notify_fn)(0, ctx->req, 0xc30, 0);
  }

  /* Create listening socket */
  s64 lfd = (s64)do_socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) return 0xdeadbeefUL;

  struct sockaddr_in sa;
  ft_memset(&sa, 0, sizeof(sa));
  sa.sin_len = sizeof(sa);
  sa.sin_family = AF_INET;
  sa.sin_port = htons(2121);
  sa.sin_addr = 0; /* INADDR_ANY */

  if ((s64)do_bind((u64)lfd, &sa, sizeof(sa)) < 0) {
    do_close((u64)lfd);
    return 0xdeadbeefUL;
  }

  do_listen((u64)lfd, 2);

  /* Accept loop */
  for (;;) {
    s64 cfd = (s64)do_accept((u64)lfd, 0, 0);
    if (cfd < 0) continue;
    ftp_session(ctx, cfd);
  }

  /* Never reached */
  return 0x46545021UL; /* "FTP!" */
}
