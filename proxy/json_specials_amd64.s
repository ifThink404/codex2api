//go:build amd64 && !purego

#include "textflag.h"

DATA slash<>+0(SB)/8, $0x5c5c5c5c5c5c5c5c
DATA slash<>+8(SB)/8, $0x5c5c5c5c5c5c5c5c
GLOBL slash<>(SB), RODATA|NOPTR, $16
DATA quote<>+0(SB)/8, $0x2222222222222222
DATA quote<>+8(SB)/8, $0x2222222222222222
GLOBL quote<>(SB), RODATA|NOPTR, $16
DATA controlMax<>+0(SB)/8, $0x1f1f1f1f1f1f1f1f
DATA controlMax<>+8(SB)/8, $0x1f1f1f1f1f1f1f1f
GLOBL controlMax<>(SB), RODATA|NOPTR, $16

// Saturated byte subtraction maps [0,31] to zero. Each 16-bit mask
// corresponds to the same 16 consecutive bytes in the result.
#define MASK(offset, reg) \
	MOVOU offset(SI), X0; \
	MOVOU X0, X1; \
	MOVOU X0, X2; \
	PCMPEQB X4, X1; \
	PCMPEQB X5, X2; \
	PSUBUSB X6, X0; \
	PCMPEQB X7, X0; \
	POR X1, X0; \
	POR X2, X0; \
	PMOVMSKB X0, reg

TEXT ·jsonStringSpecials(SB), NOSPLIT, $0-16
	MOVQ block+0(FP), SI
	MOVOU slash<>(SB), X4
	MOVOU quote<>(SB), X5
	MOVOU controlMax<>(SB), X6
	PXOR X7, X7
	MASK(0, AX)
	MASK(16, BX)
	MASK(32, CX)
	MASK(48, DX)
	SHLQ $16, BX
	SHLQ $32, CX
	SHLQ $48, DX
	ORQ BX, AX
	ORQ CX, AX
	ORQ DX, AX
	MOVQ AX, ret+8(FP)
	RET

// Two independent bitmaps allow the caller to skip escaped quotes in bulk.
#define QUOTESLASH(offset, shift) \
	MOVOU offset(SI), X0; \
	MOVOU X0, X1; \
	PCMPEQB X4, X0; \
	PCMPEQB X5, X1; \
	PMOVMSKB X0, AX; \
	PMOVMSKB X1, BX; \
	SHLQ $shift, AX; \
	SHLQ $shift, BX; \
	ORQ AX, R8; \
	ORQ BX, R9

TEXT ·jsonQuoteSlashMasks(SB), NOSPLIT, $0-24
	MOVQ block+0(FP), SI
	MOVOU quote<>(SB), X4
	MOVOU slash<>(SB), X5
	XORQ R8, R8
	XORQ R9, R9
	QUOTESLASH(0, 0)
	QUOTESLASH(16, 16)
	QUOTESLASH(32, 32)
	QUOTESLASH(48, 48)
	MOVQ R8, quotes+8(FP)
	MOVQ R9, slashes+16(FP)
	RET
