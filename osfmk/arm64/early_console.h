/* Screen diagnostics through bootstrap TTBR0 and the final kernel TTBR1. */
#ifndef _ARM64_EARLY_CONSOLE_H_
#define _ARM64_EARLY_CONSOLE_H_

#include <pexpert/arm64/board_config.h>

#if defined(MAPPLE_EARLY_CONSOLE) && defined(VIVA_EARLY_CONSOLE)
/*
 * MT6781: LK's video-mode framebuffer, ARGB8888, pitch 1088 px. It is
 * not 32MB-aligned, so the early console maps only the L2 block holding its
 * start and uses the rows that fit inside that block. The block also covers
 * part of the TEE carve-out (0x7aa00000-), so it is mapped as Device memory:
 * no speculative reads into secure DRAM.
 */
#define EARLY_CONSOLE             1
#define EARLY_CONSOLE_FB_PHYS     0x7bc10000
#define EARLY_CONSOLE_FB_BLOCK    0x7a000000
#define EARLY_CONSOLE_FB_ROWBYTES 4352
#define EARLY_CONSOLE_FB_ROWS     948
#define EARLY_CONSOLE_STAGE0      (0x7bc10000 + 2368 * 4352)
#elif defined(MAPPLE_EARLY_CONSOLE) && defined(SPACED_EARLY_CONSOLE)
/*
 * spaced: LK's boot framebuffer (mblock-15-framebuffer), the buffer mtkloader
 * leaves on screen, 1080x2412 ARGB8888, pitch 4320. Its 32MB block holds free
 * DRAM below it and nothing secure (the TEE starts at 0x79000000).
 */
#define EARLY_CONSOLE             1
#define EARLY_CONSOLE_FB_PHYS     0x771b0000
#define EARLY_CONSOLE_FB_BLOCK    0x76000000
#define EARLY_CONSOLE_FB_ROWBYTES 4320
#define EARLY_CONSOLE_FB_ROWS     2412
#define EARLY_CONSOLE_STAGE0      (0x771b0000 + 2300 * 4320)
#endif

#ifndef __ASSEMBLER__
#include <stdarg.h>
#include <stdint.h>

#ifdef EARLY_CONSOLE
void early_console_mark(unsigned int stage, const char *label);
void early_console_putc(char c);
void early_console_panic(const char *fmt, va_list *args);
void early_console_relocate(uint64_t base);
void early_console_disable(void);
void early_console_quiet(const char *cmdline);
#else
static inline void early_console_mark(unsigned int stage, const char *label)
{
	(void)stage;
	(void)label;
}
static inline void early_console_disable(void) {}
static inline void early_console_quiet(const char *cmdline)
{
	(void)cmdline;
}
#endif
#endif /* __ASSEMBLER__ */

#endif
