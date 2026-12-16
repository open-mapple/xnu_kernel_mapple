/*
 * bsd/dev/mapple_testerlog.h on a 256 KiB file image's worth of memory, every write cut at each 512 bytes.
 *   cc -Wall -Wextra -fsanitize=address,undefined tools/mapple_testerlog_test.c -o tlog_test && ./tlog_test [OUT]
 * OUT: a wrapped area written there, for a reader in another language.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../bsd/dev/mapple_testerlog.h"

#define B MAPPLE_TLOG_BLOCK
#define N MAPPLE_TLOG_SLOTS

static _Alignas(8) uint8_t disk[MAPPLE_TLOG_SIZE], mem[MAPPLE_TLOG_SIZE], old[MAPPLE_TLOG_SIZE];

static int
append(uint8_t *a, unsigned n)
{
	char t[64];
	int len = snprintf(t, sizeof(t), "call %u\nacks 3\n", n);
	return mapple_tlog_append(a, t, (size_t)len);
}

/* records lo to hi are there, whole and in order, and nothing else */
static void
expect(const uint8_t *a, uint64_t lo, uint64_t hi)
{
	uint64_t first, next = mapple_tlog_next(a, &first), n = 0;
	for (uint64_t s = first; s < next; s++) {
		const struct mapple_tlog_rec *r = mapple_tlog_get(a, s);
		char t[64];
		if (r == NULL) {
			continue;
		}
		assert(s >= lo && s <= hi);
		assert(r->len == (uint32_t)snprintf(t, sizeof(t), "call %u\nacks 3\n", (unsigned)s) && !memcmp(r->text, t, r->len));
		n++;
	}
	assert(n == hi - lo + 1);
}

static void
fresh(uint8_t *a, unsigned n)
{
	memset(a, 0, MAPPLE_TLOG_SIZE);
	assert(mapple_tlog_reset(a) == 0);
	for (unsigned i = 1; i <= n; i++) {
		assert(append(a, i) == (int)mapple_tlog_slot(i));
	}
}

/* block of mem onto disk, cut after cut bytes; the rest old, or junk as a torn flash page may read */
static void
torn(unsigned block, unsigned cut, int junk)
{
	memcpy(disk, old, sizeof(disk));
	memcpy(disk + block * B, mem + block * B, cut);
	if (junk && cut < B) {
		memset(disk + block * B + cut, 0xa5, B - cut);
	}
}

int
main(int argc, char **argv)
{
	uint64_t first;

	assert(mapple_tlog_crc("123456789", 9) == 0xcbf43926);                  /* zlib's */
	/* the place: in the last MiB, off the boot-args record's block and the last block */
	assert(MAPPLE_TLOG_TAIL_BLOCKS < 256 && MAPPLE_TLOG_TAIL_BLOCKS - MAPPLE_TLOG_BLOCKS >= 1);

	/* blank, then empty */
	memset(disk, 0, sizeof(disk));
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_BLANK && mapple_tlog_next(disk, NULL) == 0 && append(disk, 1) == -1);
	fresh(disk, 0);
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_OK && mapple_tlog_next(disk, &first) == 1 && first == 1);

	/* full, then round: the oldest goes first */
	fresh(disk, N);
	expect(disk, 1, N);
	for (unsigned i = N + 1; i <= 3 * N + 5; i++) {
		assert(append(disk, i) == (int)mapple_tlog_slot(i));
		expect(disk, i - N + 1, i);
	}
	if (argc > 1) {
		FILE *f = fopen(argv[1], "wb");
		assert(f && fwrite(disk, sizeof(disk), 1, f) == 1 && fclose(f) == 0);
	}

	/* an append cut anywhere, with room left and once round: the others stay, the next append takes the same place */
	for (unsigned have = 0; have <= N + 3; have += have < 3 ? 1 : N - 3) {
		fresh(old, have);
		memcpy(mem, old, sizeof(mem));
		int block = append(mem, have + 1);
		unsigned lo = have >= N ? have - N + 2 : 1;
		for (unsigned cut = 0; cut <= B; cut += 8) {
			for (int junk = 0; junk < 2; junk++) {
				torn((unsigned)block, cut, junk);
				assert(mapple_tlog_state(disk) == MAPPLE_TLOG_OK);
				uint64_t next = mapple_tlog_next(disk, NULL);
				if (next == have + 2) {
					expect(disk, lo, have + 1);
					continue;
				}
				assert(next == have + 1);
				if (cut || junk) {
					expect(disk, lo, have);
				}
				assert(append(disk, have + 1) == block);
				expect(disk, lo, have + 1);
			}
		}
	}

	/* one bit wrong in a record loses that record alone */
	fresh(disk, 5);
	disk[mapple_tlog_slot(3) * B + MAPPLE_TLOG_TEXT_OFF + 2] ^= 1;
	assert(mapple_tlog_get(disk, 3) == NULL && mapple_tlog_get(disk, 2) && mapple_tlog_get(disk, 4) &&
	       mapple_tlog_next(disk, NULL) == 6);

	/* a format cut anywhere is formatted again */
	memset(old, 0, sizeof(old));
	fresh(mem, 0);
	for (unsigned cut = 0; cut <= B; cut += 8) {
		for (int junk = 0; junk < 2; junk++) {
			torn(0, cut, junk);
			assert(mapple_tlog_state(disk) != MAPPLE_TLOG_FOREIGN && mapple_tlog_reset(disk) >= 0 && append(disk, 1) > 0);
			expect(disk, 1, 1);
		}
	}

	/* a clear cut anywhere in its first block is the old log or none of it; the numbers go on */
	for (int twice = 0; twice < 2; twice++) {
		fresh(old, N + 7);
		if (twice) {
			assert(mapple_tlog_reset(old) == 1 && append(old, N + 8) > 0);
		}
		uint64_t had = mapple_tlog_next(old, NULL);
		memcpy(mem, old, sizeof(mem));
		int h = mapple_tlog_reset(mem);
		assert(h == 1);
		for (unsigned cut = 0; cut <= B; cut += 8) {
			for (int junk = 0; junk < 2; junk++) {
				torn((unsigned)h, cut, junk);
				assert(mapple_tlog_state(disk) == MAPPLE_TLOG_OK && mapple_tlog_next(disk, &first) == had);
				assert(first == had || first == (twice ? (uint64_t)N + 8 : 8));
				/* the second copy cut too */
				if (cut == B) {
					memset(disk, 0xa5, B);
					assert(mapple_tlog_next(disk, &first) == had && first == had);
				}
			}
		}
		assert(mapple_tlog_next(mem, &first) == had && first == had && append(mem, (unsigned)had) > 0);
		expect(mem, had, had);
	}

	/* wrong magic: data that is not ours is never written; another version neither, even without records */
	fresh(disk, 3);
	disk[0] ^= 1;
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_OK);                      /* the other copy */
	disk[B] ^= 1;
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_FOREIGN && append(disk, 4) == -1);
	memcpy(old, disk, sizeof(old));
	assert(mapple_tlog_reset(disk) == -1 && !memcmp(old, disk, sizeof(old)));
	fresh(disk, 0);
	for (unsigned i = 0; i < 2; i++) {
		struct mapple_tlog_hdr *h = (void *)(disk + i * B);
		h->version = 2;
		h->crc = mapple_tlog_crc(h, offsetof(struct mapple_tlog_hdr, crc));
	}
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_FOREIGN);
	memset(disk, 0xff, sizeof(disk));
	assert(mapple_tlog_state(disk) == MAPPLE_TLOG_FOREIGN && mapple_tlog_next(disk, NULL) == 0);

	/* text: the longest, one more, none, and bytes that are not text */
	static char big[MAPPLE_TLOG_TEXT_MAX + 1];
	memset(big, 'x', sizeof(big));
	fresh(disk, 0);
	assert(mapple_tlog_append(disk, big, sizeof(big)) == -1 && mapple_tlog_append(disk, big, 0) == -1);
	assert(mapple_tlog_append(disk, "a\0b", 3) == -1 && mapple_tlog_append(disk, "\xc3\xa9", 2) == -1);
	assert(mapple_tlog_next(disk, NULL) == 1 && mapple_tlog_append(disk, big, sizeof(big) - 1) == 2);
	assert(mapple_tlog_get(disk, 1)->len == MAPPLE_TLOG_TEXT_MAX);

	puts("mapple_testerlog_test: ok");
	return 0;
}
