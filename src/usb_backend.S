/* H2 V3.20 USB MSC. LUN 0/1/2 map to the firmware's A/B/SD volumes. */

.set noreorder
.set noat

#if SOC == 4720
#define CAPACITY_AB 0x8017f588
#define CAPACITY_SD 0x8017f52c
#define SD_PRESENT  0x801a81c4
#define CSW_STATUS  0x80180d48
#define BOT_REMAINING 0x80180d38
#define STOCK_QUEUE 0x800128b8
#define CLEAR       0x8001a280
#elif SOC == 4750
#define CAPACITY_AB 0x8018a28c
#define CAPACITY_SD 0x80342200
#define SD_PRESENT  0x8018a370
#define CSW_STATUS  0x80187208
#define BOT_REMAINING 0x801871f8
#define STOCK_QUEUE 0x80018b9c
#define CLEAR       0x8004e9b4
#else
#error Unsupported H2 SoC
#endif

/* All stack slots belong to transfer_enter. Leave the o32 argument area free. */
#define BUFFER 16
#define SECTORS 20
#define WRITING 24
#define LUN 28
#define LBA 32
#define SAVED 36
#define RETURN 44
#define FRAME 48

.section .usb_write,"ax",@progbits
.globl usb_write
usb_write:
    addiu   $t9, $zero, 1
    b       transfer_enter
    move    $t2, $a3

/* Check the whole outstanding write before the first worker job is queued. */
.globl usb_queue_guard
usb_queue_guard:
    lui     $t2, %hi(BOT_REMAINING)
    lhu     $t2, %lo(BOT_REMAINING)($t2)
    b       transfer_enter
    addiu   $t9, $zero, 2

/* Leaf function. The caller's arguments and the read/write flag stay live. */
usb_capacity:
    sltiu   $t0, $a0, 2
    bnez    $t0, internal_capacity
    xori    $t0, $a0, 2
    bnez    $t0, unknown_capacity
    lui     $v0, %hi(CAPACITY_SD)
    lui     $t0, %hi(SD_PRESENT)
    lbu     $t0, %lo(SD_PRESENT)($t0)
    lw      $v0, %lo(CAPACITY_SD)($v0)
    jr      $ra
    movz    $v0, $zero, $t0
unknown_capacity:
    jr      $ra
    move    $v0, $zero
internal_capacity:
    lui     $v0, %hi(CAPACITY_AB)
    sll     $t0, $a0, 2
    addu    $v0, $v0, $t0
    jr      $ra
    lw      $v0, %lo(CAPACITY_AB)($v0)

write_media:
    addiu   $t0, $zero, 2
    beq     $t9, $t0, enqueue_write
    lw      $ra, RETURN($sp)
#if SOC == 4720
    move    $a1, $a2
    move    $a2, $a3
    sltiu   $t0, $a0, 2
    beqz    $t0, write_sd
    lw      $a3, BUFFER($sp)
    jal     0x80023e90  /* Internal USB wrapper keeps the reserved-sector guard. */
    nop
    b       transfer_result
    nop
write_sd:
    jal     0x80023f30
    nop
    b       transfer_result
    nop
#else
    addiu   $t0, $zero, 4
    sw      $t0, SAVED($sp)
retry_write:
    lw      $a0, LUN($sp)
    lw      $a1, LBA($sp)
    lw      $a2, SECTORS($sp)
    jal     0x8003ab34  /* Native disk index and reserved-sector guard. */
    lw      $a3, BUFFER($sp)
    beqz    $v0, transfer_return
    lw      $t0, SAVED($sp)
    addiu   $t0, $t0, -1
    bnez    $t0, retry_write
    sw      $t0, SAVED($sp)
    b       transfer_error
    nop
#endif

.macro clear_failed_read
    /* The stock BOT callers pass at most 128 sectors per read. */
    lw      $a0, BUFFER($sp)
    jal     CLEAR
    move    $a1, $zero
    b       transfer_return
    addiu   $v0, $zero, -1
.endm

#if SOC == 4720
blank_read:
    clear_failed_read
#endif

.section .usb_read,"ax",@progbits
.globl usb_read
usb_read:
    move    $t9, $zero
    move    $t2, $a3
transfer_enter:
    addiu   $sp, $sp, -FRAME
    sw      $ra, RETURN($sp)
    sw      $a1, BUFFER($sp)
    sw      $a3, SECTORS($sp)
    move    $v0, $zero
    beqz    $a3, transfer_return
    sw      $t9, WRITING($sp)
    jal     usb_capacity
    lui     $t1, %hi(CSW_STATUS)
    lbu     $t1, %lo(CSW_STATUS)($t1)
    xori    $t0, $t9, 1
    movz    $t1, $zero, $t0   /* A queued worker may outlive its command's CSW. */
    bnez    $t1, transfer_error
    sltu    $v1, $v0, $a2
    bnez    $v1, transfer_error
    subu    $v0, $v0, $a2
    sltu    $v1, $v0, $t2
    bnez    $v1, transfer_error
    sw      $a0, LUN($sp)
#if SOC == 4720
    lui     $v0, 0x8018
    sw      $zero, 0x0d28($v0)
#endif
    bnez    $t9, write_media
    sw      $a2, LBA($sp)

    /* Preserve the original device's cache maintenance around reads. */
#if SOC == 4720
    jal     0x800043d4
    nop
    jal     0x800043a4
    nop
#else
    jal     0x80006478
    nop
    jal     0x800082d4
    sw      $v0, SAVED($sp)
    jal     0x800082a4
    nop
    jal     0x8000648c
    lw      $a0, SAVED($sp)
#endif
    lw      $a0, LUN($sp)
    lw      $a1, LBA($sp)
    lw      $a2, SECTORS($sp)
#if SOC == 4720
    sltiu   $t0, $a0, 2
    beqz    $t0, read_sd
    lw      $a3, BUFFER($sp)
    jal     0x80023e5c
    nop
    b       transfer_result
    nop
read_sd:
    jal     0x80023ef4
    nop
#else
    jal     0x8003aa00
    lw      $a3, BUFFER($sp)
    b       transfer_result
    nop
#endif

.macro finish_transfer
transfer_result:
    bnez    $v0, transfer_error
    nop
transfer_return:
    lw      $ra, RETURN($sp)
    jr      $ra
    addiu   $sp, $sp, FRAME
.endm

#if SOC == 4720
    finish_transfer
enqueue_write:
    j       STOCK_QUEUE
    addiu   $sp, $sp, FRAME
#else
.section .usb_tail,"ax",@progbits
enqueue_write:
    j       STOCK_QUEUE
    addiu   $sp, $sp, FRAME
#endif

.section .usb_geometry,"ax",@progbits
.globl usb_geometry
usb_geometry:
    move    $t9, $ra
    jal     usb_capacity
    sw      $zero, ($a1)
    addiu   $v1, $zero, 2
    sw      $v1, 4($a1)
    addiu   $v1, $zero, 4
    sw      $v1, 8($a1)
    sw      $v0, 12($a1)
    move    $ra, $t9
    jr      $ra
    move    $v0, $zero

transfer_error:
    lui     $v1, %hi(CSW_STATUS)
    addiu   $v0, $zero, 1
    sb      $v0, %lo(CSW_STATUS)($v1)
    lw      $v0, WRITING($sp)
    bnez    $v0, transfer_return
    addiu   $v0, $zero, -1
    lw      $a2, SECTORS($sp)
    b       blank_read
    sll     $a2, $a2, 9

/* Stock BOT sends the read buffer before sending CSW. Clear it on failure. */
#if SOC == 4750
blank_read:
    clear_failed_read
    finish_transfer
#endif
