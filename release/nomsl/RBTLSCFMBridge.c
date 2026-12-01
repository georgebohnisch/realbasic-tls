/* Original glue based on the published Classic PPC CFM transition-vector ABI.
 * Manual references: Apple Mac OS Runtime Architectures §§2-10–2-11, 4-4;
 * Metrowerks C/C++/Assembly reference, PPC smclass GL directive.
 * R12 points to { program address, data/TOC }. Preserve argument registers
 * and LR; caller restores its r2 from the standard 20-byte linkage slot.
 * Never install or execute before a private indirect-call ABI witness passes.
 */
#if !defined(__MWERKS__) || !defined(__POWERPC__)
#error Classic Metrowerks PPC CFM assembly only
#endif
asm void __ptr_glue(void)
{
    smclass GL
    stw     r2,20(r1)
    lwz     r11,0(r12)
    lwz     r2,4(r12)
    mtctr   r11
    bctr
}
