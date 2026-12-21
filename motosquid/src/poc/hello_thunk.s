.global _start
.text
_start:
  mov %rdi, %rbx
  mov (%rbx), %r12
  add $0xa, %r12
  mov $4, %rax
  mov $1, %rdi
  lea msg(%rip), %rsi
  mov $msglen, %rdx
  call *%r12
  mov $1, %rax
  xor %rdi, %rdi
  call *%r12
  jmp fail
fail:
  jmp fail
msg:
  .ascii "HELLO_VIA_THUNK\n"
.set msglen, . - msg
