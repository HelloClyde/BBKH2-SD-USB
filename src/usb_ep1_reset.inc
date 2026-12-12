/* Restore the USB mass-storage endpoint after the first bus reset.
 * t0 is the EP1 size table, t1 the configuration descriptor, and t2 the UDC base. */
.macro restore_usb_ep1
    lbu     $t3, 1($t2)              /* POWER.HSMODE is set by the controller. */
    andi    $t3, $t3, 0x10
    beqz    $t3, 90f
    addiu   $v0, $zero, 64
    addiu   $v0, $zero, 512
90:
    lbu     $t3, 0xe($t2)
    addiu   $t4, $zero, 1
    sb      $t4, 0xe($t2)
    sh      $v0, 0x10($t2)           /* EP1 INMAXP */
    sh      $v0, 0x14($t2)           /* EP1 OUTMAXP */
    /* Reset already cleared the FIFOs and data toggles. Keep the stock
     * persistent IN settings, including DMA Mode 1 and AutoSet. */
    ori     $t4, $zero, H2_EP1_IN_CSR_MODE
    sh      $t4, 0x12($t2)
    sb      $t3, 0xe($t2)
    sw      $v0, 0($t0)
    sh      $v0, 22($t1)             /* IN wMaxPacketSize */
    sb      $v0, 29($t1)             /* OUT wMaxPacketSize is unaligned. */
    srl     $t3, $v0, 8
    sb      $t3, 30($t1)
    sync
.endm
