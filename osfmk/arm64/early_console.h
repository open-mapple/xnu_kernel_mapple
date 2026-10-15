/* Screen diagnostics through bootstrap TTBR0 and the final kernel TTBR1. */
#ifndef _ARM64_EARLY_CONSOLE_H_
#define _ARM64_EARLY_CONSOLE_H_

#include <pexpert/arm64/board_config.h>
#include <stdarg.h>
#include <stdint.h>

#if defined(MT6781)
void early_console_mark(unsigned int stage, const char *label);
void early_console_putc(char c);
void early_console_panic(const char *fmt, va_list *args);
void early_console_relocate(uint64_t base);
void early_console_disable(void);
#else
static inline void early_console_mark(unsigned int stage, const char *label)
{
	(void)stage;
	(void)label;
}
static inline void early_console_disable(void) {}
#endif

#endif
