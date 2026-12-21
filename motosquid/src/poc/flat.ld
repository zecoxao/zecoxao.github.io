ENTRY(hb_payload)
SECTIONS {
  . = 0;
  .text : { *(.text .text.* .rodata .rodata.* .data .data.* .bss .bss.*) }
  /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
