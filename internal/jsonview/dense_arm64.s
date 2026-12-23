//go:build arm64 && !purego

#include "textflag.h"

// A candidate quote is either immediately unescaped or follows at least
// two slashes. Leave the entire candidate block for the scalar parity
// check. The two lookbehind bytes and every vector load are in bounds.
#define POSSIBLE(two, one, text) \
    VCMEQ V28.B16, two.B16, two.B16; \
    VCMEQ V28.B16, one.B16, one.B16; \
    VCMEQ V29.B16, text.B16, text.B16; \
    VEOR V30.B16, one.B16, one.B16; \
    VORR two.B16, one.B16, one.B16; \
    VAND one.B16, text.B16, text.B16

TEXT ·skipEscapedQuotes(SB), NOSPLIT, $0-24
    MOVD s_base+0(FP), R0
    MOVD s_len+8(FP), R1
    ADD $1, R0, R2
    ADD $2, R0, R3
    MOVD $0, R4
    VMOVI $92, V28.B16
    VMOVI $34, V29.B16
    VMOVI $255, V30.B16
loop:
    CMP $66, R1
    BLT done
    VLD1.P (R0), [V0.B16, V1.B16, V2.B16, V3.B16]
    VLD1.P (R2), [V4.B16, V5.B16, V6.B16, V7.B16]
    VLD1.P (R3), [V8.B16, V9.B16, V10.B16, V11.B16]
    POSSIBLE(V0, V4, V8)
    POSSIBLE(V1, V5, V9)
    POSSIBLE(V2, V6, V10)
    POSSIBLE(V3, V7, V11)
    VORR V8.B16, V9.B16, V8.B16
    VORR V10.B16, V11.B16, V10.B16
    VORR V10.B16, V8.B16, V8.B16
    VADDP V8.D2, V8.D2, V8.D2
    VMOV V8.D[0], R5
    CBNZ R5, done
    ADD $64, R4
    SUB $64, R1
    B loop
done:
    MOVD R4, ret+16(FP)
    RET
