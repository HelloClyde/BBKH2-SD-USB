ENTRY(bda_main)
SECTIONS {
    . = 0x81c30040;
    .entry : { *(.text.bda_main) }
    .text : { *(.text .text.*) }
    .rodata : { *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.*) *(COMMON) }
    ASSERT(SIZEOF(.bss) == 0, "BDA contains uninitialized storage")
    /DISCARD/ : { *(.reginfo .MIPS.abiflags .pdr .comment .gnu.attributes) }
}
