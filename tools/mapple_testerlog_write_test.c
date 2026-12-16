/*
 * bsd/dev/mapple_testerlog_write.h, the kernel's append, over a disk in memory: blank, full and round, from many threads
 * at once, no area or not ours, writes that fail or lie, too many, too long.
 *   cc -Wall -Wextra -fsanitize=address,undefined tools/mapple_testerlog_write_test.c -o w && ./w    (and =thread)
 */
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>

#define UFS_BLOCK               4096u
#define DMA_BOUNCE              0x4000
#define BOOTREC_TAIL_BLOCKS     256u
#define PART                    1024u           /* blocks of the partition, from FIRST on the disk */
#define FIRST                   100u
#define END                     (FIRST + PART)
#define BASE                    (END - 192u)

typedef unsigned long clock_sec_t;
typedef unsigned int clock_usec_t;
#define lck_mtx_lock            pthread_mutex_lock
#define lck_mtx_unlock          pthread_mutex_unlock
#define Z_WAITOK                0
#define kalloc_data(n, how)     malloc(n)
#define kfree_data(p, n)        free(p)
#define printf(...)             ((void)0)

static pthread_mutex_t mapple_ufs_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t disk[(END + 10) * UFS_BLOCK], before[sizeof(disk)], dma[DMA_BOUNCE + (1u << 20)];
static struct { bool ready, writable; uint64_t first_block, nblocks; uintptr_t dma; } su;
static clock_sec_t clock_now = 1000;
static bool volume_full;
static int writes, fail_write, lie_write, fail_read;    /* the nth from here */

static void
clock_get_system_microtime(clock_sec_t *s, clock_usec_t *us)
{
	*s = clock_now;
	*us = 0;
}

static int
ufs_read_blocks(uint64_t lba, uint32_t count)
{
	assert(lba + count <= END && count * UFS_BLOCK <= 1u << 20);
	if (fail_read) {
		return EIO;
	}
	memcpy(dma + DMA_BOUNCE, disk + lba * UFS_BLOCK, count * UFS_BLOCK);
	return 0;
}

static int
bootrec_volume_clear(uint64_t lba)
{
	assert(lba == END - 256);
	memset(dma + DMA_BOUNCE, 0xee, UFS_BLOCK);      /* it reads the volume's header there */
	return volume_full ? ENOSPC : 0;
}

/* a block written, synced, read back and compared; lie: only its start arrives */
static int
bootrec_write_locked(uint64_t lba, const uint8_t *blk)
{
	assert(lba >= BASE && lba < BASE + 64);
	writes++;
	if (fail_write && --fail_write == 0) {
		return EIO;
	}
	bool lie = lie_write && --lie_write == 0;
	memcpy(disk + lba * UFS_BLOCK, blk, lie ? 16 : UFS_BLOCK);
	return lie ? EIO : 0;
}

#include "../bsd/dev/mapple_testerlog_write.h"
#undef printf

static uint8_t *const area = disk + BASE * UFS_BLOCK;

static void
fresh(int fill)
{
	memset(disk, 0x5a, sizeof(disk));
	memset(area, fill, MAPPLE_TLOG_SIZE);
	memcpy(before, disk, sizeof(disk));
	clock_now += 100000;
	writes = fail_write = lie_write = fail_read = 0;
}

static int
put(const char *t)
{
	return mapple_ufs_testerlog(t, strlen(t));
}

static int
put_n(unsigned n)
{
	char t[32];

	snprintf(t, sizeof(t), "call %u\n", n);
	return put(t);
}

static bool
has(uint64_t seq, unsigned n)
{
	const struct mapple_tlog_rec *r = mapple_tlog_get(area, seq);
	char t[32];
	int len = snprintf(t, sizeof(t), "call %u\n", n);

	return r && r->len == (uint32_t)len && memcmp(r->text, t, (size_t)len) == 0;
}

/* nothing outside the area changed, ever */
static void
rest_same(void)
{
	assert(memcmp(disk, before, BASE * UFS_BLOCK) == 0);
	assert(memcmp(area + MAPPLE_TLOG_SIZE, before + BASE * UFS_BLOCK + MAPPLE_TLOG_SIZE,
	    sizeof(disk) - BASE * UFS_BLOCK - MAPPLE_TLOG_SIZE) == 0);
}

#define THREADS 8
#define EACH    40
static int written[THREADS];

static void *
caller(void *arg)
{
	int me = (int)(intptr_t)arg;

	for (unsigned i = 0; i < EACH; i++) {
		char t[2048];
		int e;

		/* long ones, so that two at once in the same buffer or block would show */
		memset(t, 'a' + me, sizeof(t));
		while ((e = mapple_ufs_testerlog(t, sizeof(t))) == EAGAIN) {
			pthread_mutex_lock(&mapple_ufs_lock);
			clock_now += TESTERLOG_SECS;
			pthread_mutex_unlock(&mapple_ufs_lock);
		}
		assert(e == 0);
		written[me]++;
	}
	return NULL;
}

int
main(void)
{
	uint64_t first;
	char big[TESTERLOG_MAX + 1];

	su.dma = (uintptr_t)dma;
	su.first_block = FIRST;

	/* no area: no storage, a partition too small, read only, a volume up to the end, a read that fails */
	fresh(0);
	assert(put("x") == ENXIO);
	su.ready = su.writable = true;
	su.nblocks = 256;
	assert(put("x") == ENXIO);
	su.nblocks = PART;
	su.writable = false;
	assert(put("x") == EROFS);
	su.writable = true;
	volume_full = true;
	assert(put("x") == ENOSPC);
	volume_full = false;
	fail_read = 1;
	assert(put("x") == EIO);
	assert(writes == 0 && memcmp(disk, before, sizeof(disk)) == 0);

	/* something else there, or a later version's log: never written */
	fresh(0xff);
	assert(put("x") == EFTYPE);
	fresh(0);
	area[40 * UFS_BLOCK + 9] = 1;
	memcpy(before, disk, sizeof(disk));
	assert(put("x") == EFTYPE);
	assert(writes == 0 && memcmp(disk, before, sizeof(disk)) == 0);

	/* refused text leaves a blank area blank, and takes none of the records allowed */
	fresh(0);
	memset(big, 'x', sizeof(big));
	assert(mapple_ufs_testerlog(big, sizeof(big)) == EMSGSIZE && mapple_ufs_testerlog(big, 0) == EINVAL);
	for (int i = 0; i < 20; i++) {
		assert(put("\xc3\xa5") == EINVAL && mapple_ufs_testerlog("a\0b", 3) == EINVAL);
	}
	assert(writes == 0 && memcmp(disk, before, sizeof(disk)) == 0);

	/* blank: both headers, then the record; afterwards one block each; full, then round */
	assert(mapple_ufs_testerlog(big, TESTERLOG_MAX) == 0 && writes == 3 && mapple_tlog_get(area, 1)->len == TESTERLOG_MAX);
	for (unsigned n = 2; n <= 3 * MAPPLE_TLOG_SLOTS + 5; n++) {
		clock_now += TESTERLOG_SECS;
		writes = 0;
		assert(put_n(n) == 0 && writes == 1 && has(n, n));
		assert(mapple_tlog_next(area, &first) == n + 1 && first == (n > MAPPLE_TLOG_SLOTS ? n - MAPPLE_TLOG_SLOTS + 1 : 1));
		for (uint64_t s = MAX(first, 2); s <= n; s++) {
			assert(has(s, (unsigned)s));
		}
	}
	rest_same();

	/* a burst, then one each 30 s */
	fresh(0);
	for (unsigned n = 1; n <= TESTERLOG_BURST; n++) {
		assert(put_n(n) == 0);
	}
	assert(put_n(99) == EAGAIN);
	clock_now += TESTERLOG_SECS - 1;
	assert(put_n(99) == EAGAIN);
	clock_now += 1;
	assert(put_n(9) == 0 && put_n(99) == EAGAIN && has(9, 9) && mapple_tlog_next(area, NULL) == 10);

	/* a write that fails, or arrives in part, at each of the first record's three: the next call puts it right */
	for (int lie = 0; lie < 2; lie++) {
		for (int at = 1; at <= 3; at++) {
			fresh(0);
			*(lie ? &lie_write : &fail_write) = at;
			assert(put_n(1) == EIO);
			assert(put_n(2) == 0 && has(1, 2) && mapple_tlog_next(area, NULL) == 2);
			rest_same();
		}
		/* and once round: only the oldest is lost */
		fresh(0);
		for (unsigned n = 1; n <= MAPPLE_TLOG_SLOTS + 1; n++) {
			clock_now += TESTERLOG_SECS;
			assert(put_n(n) == 0);
		}
		*(lie ? &lie_write : &fail_write) = 1;
		assert(put_n(200) == EIO);
		for (unsigned n = 3; n <= MAPPLE_TLOG_SLOTS + 1; n++) {
			assert(has(n, n));
		}
		assert(put_n(201) == 0 && has(MAPPLE_TLOG_SLOTS + 2, 201));
		rest_same();
	}

	/* after the user's Clear on Android the numbers go on */
	assert(mapple_tlog_reset(area) >= 0 && mapple_tlog_next(area, &first) == MAPPLE_TLOG_SLOTS + 3 && first == MAPPLE_TLOG_SLOTS + 3);
	assert(put_n(7) == 0 && has(MAPPLE_TLOG_SLOTS + 3, 7));

	/* a state line: once until it changes, whatever lies between, and again once the log no longer has it */
	fresh(0);
#define STATE(t) mapple_ufs_testerlog_state(t, strlen(t))
	assert(STATE("cpu: on\n") == 0 && writes == 3 && STATE("cpu: on\n") == 0 && writes == 3);
	assert(put_n(5) == 0 && put("cpu\n") == 0 && STATE("cpu: on\n") == 0 && writes == 5);
	assert(STATE("cpu: off, safe boot\n") == 0 && STATE("cpu: on\n") == 0 && writes == 7);
	assert(STATE("cpu: on\n") == 0 && STATE("cp: on\n") == 0 && STATE("cpu: on\n") == 0 && writes == 8);
	for (unsigned n = 0; n < MAPPLE_TLOG_SLOTS; n++) {
		clock_now += TESTERLOG_SECS;
		assert(put_n(n) == 0);
	}
	clock_now += TESTERLOG_SECS;
	writes = 0;
	assert(STATE("cpu: on\n") == 0 && writes == 1 && STATE("cpu: on\n") == 0 && writes == 1);
	rest_same();

	/* from many threads at once, on a blank area: every record whole, every number once */
	fresh(0);
	pthread_t t[THREADS];
	for (int i = 0; i < THREADS; i++) {
		assert(pthread_create(&t[i], NULL, caller, (void *)(intptr_t)i) == 0);
	}
	for (int i = 0; i < THREADS; i++) {
		pthread_join(t[i], NULL);
		assert(written[i] == EACH);
	}
	assert(mapple_tlog_next(area, &first) == THREADS * EACH + 1 && first == THREADS * EACH - MAPPLE_TLOG_SLOTS + 1);
	for (uint64_t s = first; s <= THREADS * EACH; s++) {
		const struct mapple_tlog_rec *r = mapple_tlog_get(area, s);
		assert(r && r->len == 2048);
		for (uint32_t i = 1; i < r->len; i++) {
			assert(r->text[i] == r->text[0]);
		}
	}
	rest_same();

	puts("mapple_testerlog_write_test: ok");
	return 0;
}
