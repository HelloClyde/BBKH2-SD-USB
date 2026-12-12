#include "usb_high_speed_profile.h"
#include "usb_ep1_reset.inc"

#if SOC == 4720
#define EP1_PACKET_SIZE H2_EP1_MPS_4720
#define RESET_NOTICE H2_RESET_NOTICE_4720
#elif SOC == 4750
#define EP1_PACKET_SIZE H2_EP1_MPS_4750
#define RESET_NOTICE H2_RESET_NOTICE_4750
#else
#error Unsupported H2 SoC
#endif

.set noreorder
.set nomacro
.section .h2_usb_reset,"ax",@progbits
    lui     $t0, %hi(EP1_PACKET_SIZE)
    addiu   $t0, $t0, %lo(EP1_PACKET_SIZE)
    addiu   $t1, $t0, -H2_EP1_MPS_FROM_CONFIG
    lui     $t2, 0xb304
    restore_usb_ep1

    /* Continue the stock first-reset notification with its arguments intact. */
    lui     $t9, %hi(RESET_NOTICE)
    addiu   $t9, $t9, %lo(RESET_NOTICE)
    jr      $t9
    nop
