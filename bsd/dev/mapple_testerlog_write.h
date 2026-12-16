/*
 * One record into the tester log (mapple_testerlog.h), for bsd/dev/mapple_ufs.c, after its boot-args record's code, and
 * for tools/mapple_testerlog_write_test.c with a disk of its own.
 */
#include "mapple_testerlog.h"

#define TESTERLOG_MAX   2048u   /* bytes of one record */
#define TESTERLOG_BURST 8u      /* records at once, then one each TESTERLOG_SECS */
#define TESTERLOG_SECS  30u

int mapple_ufs_testerlog(const char *text, size_t len);

/*
 * ENXIO no partition with room for the area, EROFS without mp_ufsrw=1, ENOSPC when the HFS+ volume reaches the last MiB,
 * EFTYPE when the area holds something else, which is then never written, EAGAIN too many, EMSGSIZE, EINVAL not text.
 */
int
mapple_ufs_testerlog(const char *text, size_t len)
{
	static uint32_t left = TESTERLOG_BURST;
	static clock_sec_t since;
	clock_sec_t now;
	clock_usec_t us;
	int error, first = -1, block;

	if (len > TESTERLOG_MAX) {
		return EMSGSIZE;
	}
	if (!su.ready || su.nblocks <= BOOTREC_TAIL_BLOCKS) {
		return ENXIO;
	}
	if (!su.writable) {
		return EROFS;
	}
	uint8_t *area = kalloc_data(MAPPLE_TLOG_SIZE, Z_WAITOK);
	if (area == NULL) {
		return ENOMEM;
	}
	uint64_t end = su.first_block + su.nblocks, base = end - MAPPLE_TLOG_TAIL_BLOCKS;

	lck_mtx_lock(&mapple_ufs_lock);
	clock_get_system_microtime(&now, &us);
	uint64_t more = (now - since) / TESTERLOG_SECS;
	left = (uint32_t)MIN(left + more, TESTERLOG_BURST);
	since = left == TESTERLOG_BURST ? now : since + more * TESTERLOG_SECS;
	if (left == 0) {
		error = EAGAIN;
		goto out;
	}
	if ((error = bootrec_volume_clear(end - BOOTREC_TAIL_BLOCKS)) != 0 ||
	    (error = ufs_read_blocks(base, MAPPLE_TLOG_BLOCKS)) != 0) {
		goto out;
	}
	memcpy(area, (const void *)(su.dma + DMA_BOUNCE), MAPPLE_TLOG_SIZE);
	enum mapple_tlog_state state = mapple_tlog_state(area);
	if (state == MAPPLE_TLOG_FOREIGN) {
		error = EFTYPE;
		goto out;
	}
	if (state == MAPPLE_TLOG_BLANK) {
		first = mapple_tlog_reset(area);
	}
	if ((block = mapple_tlog_append(area, text, len)) < 0) {
		error = EINVAL;
		goto out;
	}
	left--;
	if (first >= 0) {
		error = bootrec_write_locked(base + (uint32_t)first, area + (uint32_t)first * MAPPLE_TLOG_BLOCK);
		first ^= 1;
		if (!error) {
			error = bootrec_write_locked(base + (uint32_t)first, area + (uint32_t)first * MAPPLE_TLOG_BLOCK);
		}
	}
	if (!error) {
		error = bootrec_write_locked(base + (uint32_t)block, area + (uint32_t)block * MAPPLE_TLOG_BLOCK);
	}
	printf("UFS: tester log record %s (block 0x%llx)\n", error ? "NOT written" : "written",
	    (unsigned long long)(base + (uint32_t)block));
out:
	lck_mtx_unlock(&mapple_ufs_lock);
	kfree_data(area, MAPPLE_TLOG_SIZE);
	return error;
}
