//go:build amd64 && !purego

#include "textflag.h"

DATA slash<>+0(SB)/8, $0x5c5c5c5c5c5c5c5c
DATA slash<>+8(SB)/8, $0x5c5c5c5c5c5c5c5c
GLOBL slash<>(SB), RODATA|NOPTR, $16
DATA quote<>+0(SB)/8, $0x2222222222222222
DATA quote<>+8(SB)/8, $0x2222222222222222
GLOBL quote<>(SB), RODATA|NOPTR, $16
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
