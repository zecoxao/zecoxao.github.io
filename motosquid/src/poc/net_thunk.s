.global _start
.text
_start:
  mov %rdi, %rbx
  mov (%rbx), %r12
  add $0xa, %r12
  mov $97, %rax
  mov $2, %rdi
  mov $1, %rsi
  xor %rdx, %rdx
  call *%r12
  test %rax, %rax
  jle fail
  mov %rax, %r13
  mov %r13, %rdi
  lea addr(%rip), %rsi
  mov $16, %rdx
  mov $98, %rax
  call *%r12
  test %rax, %rax
  js fail
  mov $4, %rax
  mov %r13, %rdi
  lea msg(%rip), %rsi
  mov $msglen, %rdx
  call *%r12
fail:
  mov $1, %rax
  xor %rdi, %rdi
  call *%r12
  jmp fail
addr:
  .byte 16, 2
  .byte 0x04, 0xd2
  .byte 192, 168, 1, 33
  .byte 0, 0, 0, 0, 0, 0, 0, 0
msg:
  .ascii "NET_PAYLOAD_OK_FROM_PS5\n"
.set msglen, . - msg
