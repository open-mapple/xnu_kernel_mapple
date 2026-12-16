/*
 * The tester log: text records Crystal keeps in its own partition, outside the HFS+ volume, for the installer to read
 * from Android. Shared by the kernel (the only writer of records), the installer (reads, clears) and
 * tools/mapple_testerlog_test.c. Little endian, 4 KiB blocks.
 *
 * Place: MAPPLE_TLOG_BLOCKS blocks from block nblocks - MAPPLE_TLOG_TAIL_BLOCKS of the partition that holds the root
 * (xnusys, or userdata in a single boot): inside the last MiB, after the boot-args record (nblocks - 256) and before
 * the HFS+ alternate header at the partition's end. The volume must end before that MiB.
 *
 * Blocks 0 and 1 are two copies of the header, written at format and clear only; every other block holds one record.
 * Record seq lives in block MAPPLE_TLOG_HDRS + (seq - 1) % MAPPLE_TLOG_SLOTS, so the newest one whole says where the
 * next goes and an append writes a single block: a power cut during it loses that record and the oldest, no other.
 *
 * An area whose records are all zero and whose header is not one of ours is blank, and the kernel may format it.
 * Anything else without a sound header is foreign: nothing writes it but the user's Clear on Android.
 */
#ifndef _BSD_DEV_MAPPLE_TESTERLOG_H
#define _BSD_DEV_MAPPLE_TESTERLOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MAPPLE_TLOG_TAIL_BLOCKS 192u    /* from the partition's end: 768 KiB */
#define MAPPLE_TLOG_BLOCKS      64u     /* 256 KiB */
#define MAPPLE_TLOG_BLOCK       4096u
#define MAPPLE_TLOG_SIZE        (MAPPLE_TLOG_BLOCKS * MAPPLE_TLOG_BLOCK)
#define MAPPLE_TLOG_HDRS        2u
#define MAPPLE_TLOG_SLOTS       (MAPPLE_TLOG_BLOCKS - MAPPLE_TLOG_HDRS)
#define MAPPLE_TLOG_VERSION     1u
#define MAPPLE_TLOG_MAGIC       "MAPPLETL"
#define MAPPLE_TLOG_REC_MAGIC   "MTLR"

struct mapple_tlog_hdr {
	char magic[8];
	uint32_t version;                       /* a later one keeps magic, version and crc where they are */
	uint32_t area_size;                     /* MAPPLE_TLOG_SIZE */
	uint64_t seq;                           /* the first record that counts: older ones were cleared */
	uint32_t write_off;                     /* its block's byte offset in the area */
	uint32_t gen;                           /* the higher of two sound copies applies */
	uint32_t reserved[7];
	uint32_t crc;                           /* CRC-32 (zlib's) of the 60 bytes before it */
};
_Static_assert(sizeof(struct mapple_tlog_hdr) == 64, "MAPPLETL header");

#define MAPPLE_TLOG_TEXT_OFF    24u
#define MAPPLE_TLOG_TEXT_MAX    (MAPPLE_TLOG_BLOCK - MAPPLE_TLOG_TEXT_OFF)

struct mapple_tlog_rec {
	char magic[4];
	uint32_t crc;                           /* CRC-32 of seq to the text's end */
	uint64_t seq;                           /* from 1, never reused */
	uint32_t len;                           /* of text: 1 to MAPPLE_TLOG_TEXT_MAX */
	uint32_t reserved;
	char text[MAPPLE_TLOG_TEXT_MAX];        /* printable ASCII and newlines, no NUL; zeros after it */
};
_Static_assert(offsetof(struct mapple_tlog_rec, text) == MAPPLE_TLOG_TEXT_OFF, "MAPPLETL record");
_Static_assert(sizeof(struct mapple_tlog_rec) == MAPPLE_TLOG_BLOCK, "MAPPLETL record");

enum mapple_tlog_state { MAPPLE_TLOG_OK, MAPPLE_TLOG_BLANK, MAPPLE_TLOG_FOREIGN };

static inline uint32_t
mapple_tlog_crc(const void *data, size_t n)
{
	const uint8_t *p = data;
	uint32_t c = 0xffffffffu;
	while (n--) {
		c ^= *p++;
		for (int i = 0; i < 8; i++) {
			c = (c >> 1) ^ (0xedb88320u & -(c & 1));
		}
	}
	return ~c;
}

/* The block record seq lives in. */
static inline uint32_t
mapple_tlog_slot(uint64_t seq)
{
	return MAPPLE_TLOG_HDRS + (uint32_t)((seq - 1) % MAPPLE_TLOG_SLOTS);
}

static inline bool
mapple_tlog_hdr_ok(const struct mapple_tlog_hdr *h)
{
	return memcmp(h->magic, MAPPLE_TLOG_MAGIC, 8) == 0 && h->version == MAPPLE_TLOG_VERSION &&
	       h->area_size == MAPPLE_TLOG_SIZE && h->seq != 0 &&
	       h->write_off == mapple_tlog_slot(h->seq) * MAPPLE_TLOG_BLOCK &&
	       h->crc == mapple_tlog_crc(h, offsetof(struct mapple_tlog_hdr, crc));
}

/* area: the whole area, 8-byte aligned, here and below. The header block that applies, or -1. */
static inline int
mapple_tlog_current(const uint8_t *area)
{
	const struct mapple_tlog_hdr *a = (const void *)area, *b = (const void *)(area + MAPPLE_TLOG_BLOCK);
	bool aok = mapple_tlog_hdr_ok(a), bok = mapple_tlog_hdr_ok(b);
	if (aok && bok) {
		return b->gen > a->gen ? 1 : 0;
	}
	return aok ? 0 : bok ? 1 : -1;
}

static inline enum mapple_tlog_state
mapple_tlog_state(const uint8_t *area)
{
	if (mapple_tlog_current(area) >= 0) {
		return MAPPLE_TLOG_OK;
	}
	for (uint32_t i = 0; i < MAPPLE_TLOG_HDRS; i++) {
		const struct mapple_tlog_hdr *h = (const void *)(area + i * MAPPLE_TLOG_BLOCK);
		if (memcmp(h->magic, MAPPLE_TLOG_MAGIC, 8) == 0 && h->version != MAPPLE_TLOG_VERSION &&
		    h->crc == mapple_tlog_crc(h, offsetof(struct mapple_tlog_hdr, crc))) {
			return MAPPLE_TLOG_FOREIGN;
		}
	}
	for (size_t i = MAPPLE_TLOG_HDRS * MAPPLE_TLOG_BLOCK; i < MAPPLE_TLOG_SIZE; i++) {
		if (area[i] != 0) {
			return MAPPLE_TLOG_FOREIGN;
		}
	}
	return MAPPLE_TLOG_BLANK;
}

/* Record seq if it is there whole, else NULL. */
static inline const struct mapple_tlog_rec *
mapple_tlog_get(const uint8_t *area, uint64_t seq)
{
	const struct mapple_tlog_rec *r = (const void *)(area + mapple_tlog_slot(seq) * MAPPLE_TLOG_BLOCK);
	return memcmp(r->magic, MAPPLE_TLOG_REC_MAGIC, 4) == 0 && r->seq == seq && r->len != 0 &&
	       r->len <= MAPPLE_TLOG_TEXT_MAX &&
	       r->crc == mapple_tlog_crc(&r->seq, MAPPLE_TLOG_TEXT_OFF - offsetof(struct mapple_tlog_rec, seq) + r->len) ?
	       r : NULL;
}

/*
 * The seq the next record takes, 0 without a sound header; *first (if given) the oldest that may be there. Readers:
 *   for (s = first; s < next; s++) if ((r = mapple_tlog_get(area, s)) != NULL) ...
 */
static inline uint64_t
mapple_tlog_next(const uint8_t *area, uint64_t *first)
{
	int cur = mapple_tlog_current(area);
	if (cur < 0) {
		return 0;
	}
	uint64_t base = ((const struct mapple_tlog_hdr *)(const void *)(area + (uint32_t)cur * MAPPLE_TLOG_BLOCK))->seq;
	uint64_t next = base;
	for (uint32_t i = MAPPLE_TLOG_HDRS; i < MAPPLE_TLOG_BLOCKS; i++) {
		uint64_t seq = ((const struct mapple_tlog_rec *)(const void *)(area + i * MAPPLE_TLOG_BLOCK))->seq;
		if (seq >= next && seq != UINT64_MAX && mapple_tlog_slot(seq) == i && mapple_tlog_get(area, seq) != NULL) {
			next = seq + 1;
		}
	}
	if (first != NULL) {
		*first = next - base > MAPPLE_TLOG_SLOTS ? next - MAPPLE_TLOG_SLOTS : base;
	}
	return next;
}

static inline void
mapple_tlog_hdr_set(uint8_t *area, uint32_t block, uint64_t seq, uint32_t gen)
{
	struct mapple_tlog_hdr *h = (void *)(area + block * MAPPLE_TLOG_BLOCK);
	memset(h, 0, MAPPLE_TLOG_BLOCK);
	memcpy(h->magic, MAPPLE_TLOG_MAGIC, 8);
	h->version = MAPPLE_TLOG_VERSION;
	h->area_size = MAPPLE_TLOG_SIZE;
	h->seq = seq;
	h->write_off = mapple_tlog_slot(seq) * MAPPLE_TLOG_BLOCK;
	h->gen = gen;
	h->crc = mapple_tlog_crc(h, offsetof(struct mapple_tlog_hdr, crc));
}

/*
 * A blank area formatted, or a sound one cleared, in memory. Returns the header block to write first (0 or 1); then the
 * other one, then, after a clear, the records (now zeros). -1: foreign, nothing changed.
 */
static inline int
mapple_tlog_reset(uint8_t *area)
{
	enum mapple_tlog_state st = mapple_tlog_state(area);
	if (st == MAPPLE_TLOG_FOREIGN) {
		return -1;
	}
	uint64_t seq = 1;
	uint32_t gen = 1, first = 0;
	if (st == MAPPLE_TLOG_OK) {
		uint32_t cur = (uint32_t)mapple_tlog_current(area);
		seq = mapple_tlog_next(area, NULL);
		gen = ((const struct mapple_tlog_hdr *)(const void *)(area + cur * MAPPLE_TLOG_BLOCK))->gen + 1;
		first = cur ^ 1;
	}
	mapple_tlog_hdr_set(area, first, seq, gen);
	mapple_tlog_hdr_set(area, first ^ 1, seq, gen);
	memset(area + MAPPLE_TLOG_HDRS * MAPPLE_TLOG_BLOCK, 0, MAPPLE_TLOG_SLOTS * MAPPLE_TLOG_BLOCK);
	return (int)first;
}

/* The next record put into the area in memory. Returns its block, the only one to write; -1: no sound header or bad text. */
static inline int
mapple_tlog_append(uint8_t *area, const char *text, size_t len)
{
	uint64_t seq = mapple_tlog_next(area, NULL);
	if (seq == 0 || len == 0 || len > MAPPLE_TLOG_TEXT_MAX) {
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		if (text[i] != '\n' && (text[i] < 0x20 || text[i] > 0x7e)) {
			return -1;
		}
	}
	uint32_t block = mapple_tlog_slot(seq);
	struct mapple_tlog_rec *r = (void *)(area + block * MAPPLE_TLOG_BLOCK);
	memset(r, 0, sizeof(*r));
	memcpy(r->magic, MAPPLE_TLOG_REC_MAGIC, 4);
	r->seq = seq;
	r->len = (uint32_t)len;
	memcpy(r->text, text, len);
	r->crc = mapple_tlog_crc(&r->seq, MAPPLE_TLOG_TEXT_OFF - offsetof(struct mapple_tlog_rec, seq) + len);
	return (int)block;
}

#endif /* _BSD_DEV_MAPPLE_TESTERLOG_H */
