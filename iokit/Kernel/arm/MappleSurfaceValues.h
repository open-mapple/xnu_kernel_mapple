/*
 * Values (selectors 9, 10, 11), iOS 18's layout: every struct in is {u32 id, 8 bytes, payload at 0xc}, and the
 * copy reply is {u32 length, u32 generation, u32 0, serialized dictionary at 0xc}. No kernel headers here:
 * tools/surface_values_test.c checks the reply against IOKit's own parser on the host.
 */
#ifndef _MAPPLE_SURFACE_VALUES_H
#define _MAPPLE_SURFACE_VALUES_H

#include <stdint.h>
#include <string.h>

#define MAPPLE_SURFACE_VALUES_IN         0xc     /* serialized [dict] or [value, key] (sel 9), key and NUL (sel 11) */
#define MAPPLE_SURFACE_VALUES_OUT        0xc     /* the dictionary in selector 10's reply */

/* Selector 10's reply into out (MAPPLE_SURFACE_VALUES_OUT + n bytes). */
static inline void
mapple_surface_values_reply(uint8_t *out, const void *data, uint32_t n, uint32_t gen)
{
	uint32_t zero = 0;
	memcpy(out, &n, 4);
	memcpy(out + 4, &gen, 4);
	memcpy(out + 8, &zero, 4);
	memcpy(out + MAPPLE_SURFACE_VALUES_OUT, data, n);
}

#endif
