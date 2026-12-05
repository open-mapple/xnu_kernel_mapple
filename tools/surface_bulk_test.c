/*
 * iokit/Kernel/arm/MappleSurfaceBulk.h on this machine: which state page bytes selector 27 and trap 9 change.
 *   cc -Wall tools/surface_bulk_test.c -o surface_bulk_test && ./surface_bulk_test
 */
#include <assert.h>
#include <stdio.h>
#include "../iokit/Kernel/arm/MappleSurfaceBulk.h"

#define PAGE 0x100
#define BULK(st) ((st) + MAPPLE_SURFACE_STATE_BULK)

static uint8_t in[MAPPLE_SURFACE_BULK_IN], zero[PAGE];

static void
call(uint8_t *st, uint64_t size, uint64_t mask)
{
	memcpy(in + MAPPLE_SURFACE_BULK_IN_SIZE, &size, 8);
	memcpy(in + MAPPLE_SURFACE_BULK_IN_MASK, &mask, 8);
	mapple_surface_bulk_set(st, in);
}

int
main(void)
{
	uint8_t st[PAGE];
	uint32_t id = 7, gen = 5, vsize = 0;

	for (int i = 0; i < 0x78; i++) {
		in[i] = (uint8_t)(i + 1);
	}
	memcpy(in + MAPPLE_SURFACE_BULK_IN_ID, &id, 4);

	/* a surface with no values: all 18 fields land in the block, the value generation and size stay as they were */
	memset(st, 0, sizeof(st));
	memcpy(st + 0x20, &gen, 4);
	memcpy(st + 0x28, &vsize, 4);
	call(st, MAPPLE_SURFACE_BULK_SIZE, 0x3ffff);
	for (int i = 0; i < MAPPLE_SURFACE_BULK_SIZE; i++) {
		assert(BULK(st)[i] == (i == 0x66 || i == 0x67 ? 0 : in[i]));   /* 0x66, 0x67: padding */
	}
	memcpy(&gen, st + 0x20, 4);
	memcpy(&vsize, st + 0x28, 4);
	assert(gen == 5 && vsize == 0);
	assert(memcmp(st, zero, 0x20) == 0 && memcmp(st + 0x24, zero, 4) == 0 && memcmp(st + 0x2c, zero, 4) == 0);
	assert(memcmp(BULK(st) + MAPPLE_SURFACE_BULK_SIZE, zero, PAGE - 0x30 - MAPPLE_SURFACE_BULK_SIZE) == 0);

	/* the fields iOS 16's layout lacked: 15 at 0x68, 16 at 0x70, 17 at 0x65 */
	memset(st, 0, sizeof(st));
	call(st, MAPPLE_SURFACE_BULK_SIZE, 1ull << 15);
	assert(memcmp(BULK(st) + 0x68, in + 0x68, 8) == 0 && memcmp(BULK(st), zero, 0x68) == 0);
	memset(st, 0, sizeof(st));
	call(st, MAPPLE_SURFACE_BULK_SIZE, 1ull << 16);
	assert(memcmp(BULK(st) + 0x70, in + 0x70, 4) == 0 && memcmp(BULK(st), zero, 0x70) == 0);
	memset(st, 0, sizeof(st));
	call(st, MAPPLE_SURFACE_BULK_SIZE, 1ull << 17);
	assert(BULK(st)[0x65] == in[0x65] && BULK(st)[0x64] == 0 && BULK(st)[0x66] == 0);

	/* a field past the caller's size, and mask bits past 17, change nothing */
	memset(st, 0, sizeof(st));
	call(st, 0x70, 1ull << 16);
	call(st, MAPPLE_SURFACE_BULK_SIZE, ~0x3ffffull);
	assert(memcmp(st, zero, sizeof(st)) == 0);

	/* trap 9: the clean aperture (bit 11) cleared, the colour primaries (bit 3) kept, then everything */
	call(st, MAPPLE_SURFACE_BULK_SIZE, 0x3ffff);
	mapple_surface_bulk_clear(BULK(st), 1ull << 11);
	assert(memcmp(BULK(st) + 0x40, zero, 24) == 0 && BULK(st)[0x38] == in[0x38]);
	mapple_surface_bulk_clear(BULK(st), 0x3ffff);
	assert(memcmp(st, zero, sizeof(st)) == 0);

	printf("surface_bulk_test: ok\n");
	return 0;
}
