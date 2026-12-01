
/*
 * Original branchless 64-bit logical shift thunk, count 0..63.
 * ABI verified from the MIT BearSSL hmac_ct caller in the private PEF:
 * r3:r4 input, count r5, result r3:r4. No vendor implementation referenced.
 * PowerPC word shifts are zero for counts 32..63 (low six bits).
 * Only volatile r3-r8 and XER carry are used. Constant instruction path.
 */
asm void __shr2u(void)
{
    smclass PR
    subfic  r6,r5,32
    addi    r8,r5,-32
    slw     r7,r3,r6
    srw     r8,r3,r8
    srw     r4,r4,r5
    srw     r3,r3,r5
    or      r4,r4,r7
    or      r4,r4,r8
    blr
}
