/*
 * Bulk attachments (colour primaries, transfer function, clean aperture, ...), iOS 18's layout: selector 27's struct
 * in and the block clients read straight from the state page. No kernel headers here: tools/surface_bulk_test.c
 * checks it on the host.
 */
#ifndef _MAPPLE_SURFACE_BULK_H
#define _MAPPLE_SURFACE_BULK_H

#include <stdint.h>
#include <string.h>

/* IOSurfaceClientSetBulkAttachments: struct in 0x90 {0x74 bytes, pad, u64 size (<= 0x74), u64 mask, u32 id} */
#define MAPPLE_SURFACE_STATE_BULK        0x30    /* the block's offset in the state page */
#define MAPPLE_SURFACE_BULK_SIZE         0x74
#define MAPPLE_SURFACE_BULK_IN           0x90
#define MAPPLE_SURFACE_BULK_IN_SIZE      0x78
#define MAPPLE_SURFACE_BULK_IN_MASK      0x80
#define MAPPLE_SURFACE_BULK_IN_ID        0x88

/* mask bit -> offset and length in the block, as IOSurface's getDirtyMask compares them */
static const struct { uint8_t off, len; } mapple_surface_bulk_fields[18] = {
	{ 0x00, 32 }, { 0x20, 16 }, { 0x30, 8 }, { 0x38, 1 }, { 0x39, 1 }, { 0x3a, 1 }, { 0x3b, 1 }, { 0x3c, 1 },
	{ 0x3d, 1 }, { 0x3e, 1 }, { 0x3f, 1 }, { 0x40, 24 }, { 0x58, 4 }, { 0x5c, 8 }, { 0x64, 1 }, { 0x68, 8 },
	{ 0x70, 4 }, { 0x65, 1 },
};

/*
 * Selector 27: the fields of the caller's mask that lie within its size, copied into the state page's block. The
 * value generation is left alone: iOS 18 reads the block straight from the page, and a new generation makes every
 * client fetch the non-bulk values (selector 10).
 */
static inline void
mapple_surface_bulk_set(uint8_t *state, const uint8_t *in)
{
	uint8_t *bulk = state + MAPPLE_SURFACE_STATE_BULK;
	uint64_t size, mask;
	memcpy(&size, in + MAPPLE_SURFACE_BULK_IN_SIZE, 8);
	memcpy(&mask, in + MAPPLE_SURFACE_BULK_IN_MASK, 8);
	for (uint32_t bit = 0; bit < 18; bit++) {
		uint32_t off = mapple_surface_bulk_fields[bit].off, n = mapple_surface_bulk_fields[bit].len;
		if ((mask & (1ull << bit)) && off + n <= size && off + n <= MAPPLE_SURFACE_BULK_SIZE) {
			memcpy(bulk + off, in + off, n);
		}
	}
}

/* Trap 9: the fields of mask cleared. */
static inline void
mapple_surface_bulk_clear(uint8_t *bulk, uint64_t mask)
{
	for (uint32_t bit = 0; bit < 18; bit++) {
		if (mask & (1ull << bit)) {
			memset(bulk + mapple_surface_bulk_fields[bit].off, 0, mapple_surface_bulk_fields[bit].len);
		}
	}
}

#endif
