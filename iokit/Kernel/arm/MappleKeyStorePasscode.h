/*
 * The passcode record of the built-in AppleKeyStore. There is no Secure
 * Enclave: the verifier is a PBKDF2-HMAC-SHA256 of the passcode with a random
 * salt, kept in a file only root can read, so a copy of that file can be
 * attacked offline. It locks the UI; it does not protect data.
 *
 * The file holds two slots; each write goes to the older one with the next
 * sequence number, so a torn write leaves the other intact.
 *
 * A store without a valid record (missing, unreadable, corrupt) is locked and
 * takes no passcode: it is never read as "no passcode". A new passcode is
 * staged by 15, serialized by 3 and committed by 5 under the next generation;
 * only 9 unlocks.
 */
#ifndef _MAPPLE_KEYSTORE_PASSCODE_H
#define _MAPPLE_KEYSTORE_PASSCODE_H

__BEGIN_DECLS
#include <corecrypto/cchmac.h>
#include <corecrypto/ccsha2.h>
#include <corecrypto/cc.h>
__END_DECLS

#define MAPPLE_AKS_REC_MAGIC    0x314b504du     /* "MPK1" */
#define MAPPLE_AKS_SALT_LEN     16
#define MAPPLE_AKS_HASH_LEN     32
#define MAPPLE_AKS_ITERATIONS   20000
#define MAPPLE_AKS_SECRET_MAX   128

struct mapple_aks_rec {
	uint32_t magic;
	uint32_t seq;
	uint32_t has;           /* a passcode is set */
	uint32_t iter;
	uint8_t  salt[MAPPLE_AKS_SALT_LEN];
	uint8_t  hash[MAPPLE_AKS_HASH_LEN];
	uint32_t failed;        /* wrong attempts since the last right one */
	uint32_t gen;           /* passcode generation, one up per committed change */
	uint64_t until;         /* no attempt before this calendar second */
	uint8_t  sum[MAPPLE_AKS_HASH_LEN];      /* HMAC-SHA256, empty key, of everything above */
};

enum {
	MAPPLE_AKS_OK = 0,
	MAPPLE_AKS_WRONG,
	MAPPLE_AKS_WAIT,
	MAPPLE_AKS_REFUSED,     /* not in a state to take this request */
};

/* iOS's delays after the nth wrong passcode (Apple Platform Security). */
static inline uint64_t
mapple_aks_delay(uint32_t failed)
{
	if (failed < 5) {
		return 0;
	}
	if (failed == 5) {
		return 60;
	}
	if (failed == 6) {
		return 5 * 60;
	}
	if (failed <= 8) {
		return 15 * 60;
	}
	return 60 * 60;
}

/* PBKDF2-HMAC-SHA256, one 32-byte block. */
static inline void
mapple_aks_derive(const void *pw, size_t pwlen, const uint8_t *salt, size_t saltlen, uint32_t iter, uint8_t out[32])
{
	const struct ccdigest_info *di = ccsha256_di();
	uint8_t blk[64 + 4], u[32], v[32];

	if (saltlen > 64) {
		saltlen = 64;
	}
	memcpy(blk, salt, saltlen);
	blk[saltlen] = 0;
	blk[saltlen + 1] = 0;
	blk[saltlen + 2] = 0;
	blk[saltlen + 3] = 1;
	cchmac(di, pwlen, pw, saltlen + 4, blk, u);
	memcpy(out, u, 32);
	for (uint32_t i = 1; i < iter; i++) {
		cchmac(di, pwlen, pw, 32, u, v);
		memcpy(u, v, 32);
		for (int j = 0; j < 32; j++) {
			out[j] ^= u[j];
		}
	}
	cc_clear(sizeof(u), u);
	cc_clear(sizeof(v), v);
}

static inline void
mapple_aks_rec_sum(const struct mapple_aks_rec *r, uint8_t sum[32])
{
	cchmac(ccsha256_di(), 0, "", offsetof(struct mapple_aks_rec, sum), r, sum);
}

static inline bool
mapple_aks_rec_valid(const struct mapple_aks_rec *r)
{
	uint8_t sum[32];

	if (r->magic != MAPPLE_AKS_REC_MAGIC) {
		return false;
	}
	mapple_aks_rec_sum(r, sum);
	return cc_cmp_safe(sizeof(sum), sum, r->sum) == 0;
}

/* The newer valid slot, or NULL when neither is. */
static inline const struct mapple_aks_rec *
mapple_aks_rec_pick(const struct mapple_aks_rec slot[2])
{
	bool a = mapple_aks_rec_valid(&slot[0]), b = mapple_aks_rec_valid(&slot[1]);

	if (a && b) {
		return (int32_t)(slot[1].seq - slot[0].seq) > 0 ? &slot[1] : &slot[0];
	}
	return a ? &slot[0] : b ? &slot[1] : NULL;
}

/*
 * Check a passcode at calendar second now. A wrong one (not an empty one)
 * counts and starts the next delay; nothing is tried while a delay runs (*wait: seconds left). A
 * clock set back cannot stretch a delay past its length.
 */
static inline int
mapple_aks_check(struct mapple_aks_rec *r, const void *pw, size_t len, uint64_t now, uint64_t *wait)
{
	uint8_t h[32];
	uint64_t d;

	*wait = 0;
	if (!r->has) {
		return MAPPLE_AKS_OK;
	}
	d = mapple_aks_delay(r->failed);
	if (r->until > now + d) {
		r->until = now + d;
	}
	if (now < r->until) {
		*wait = r->until - now;
		return MAPPLE_AKS_WAIT;
	}
	if (len == 0) {
		return MAPPLE_AKS_WRONG;        /* an empty one is never a try */
	}
	mapple_aks_derive(pw, len, r->salt, sizeof(r->salt), r->iter, h);
	if (cc_cmp_safe(sizeof(h), h, r->hash) == 0) {
		cc_clear(sizeof(h), h);
		r->failed = 0;
		r->until = 0;
		return MAPPLE_AKS_OK;
	}
	cc_clear(sizeof(h), h);
	r->failed++;
	r->until = now + mapple_aks_delay(r->failed);
	*wait = r->until - now;
	return MAPPLE_AKS_WRONG;
}

/* The store in memory: the committed record and at most one staged change. */
struct mapple_aks_store {
	struct mapple_aks_rec rec;
	bool     valid;         /* rec was read (or created) and checks out */
	bool     locked;
	bool     staged, serialized;
	uint64_t stage_handle;
	int      stage_pid;
	uint32_t stage_gen;     /* rec.gen when staged */
	struct mapple_aks_rec stage;
};

/* Boot, or the record (re)read: r NULL = no valid record. Locked unless valid with no passcode. */
static inline void
mapple_aks_restart(struct mapple_aks_store *st, const struct mapple_aks_rec *r)
{
	st->valid = r != NULL;
	if (r != NULL) {
		st->rec = *r;
	}
	st->locked = !st->valid || st->rec.has;
	st->staged = st->serialized = false;
}

static inline void
mapple_aks_lock(struct mapple_aks_store *st)
{
	st->locked = !st->valid || st->rec.has;
	st->staged = st->serialized = false;
}

/* 9 and 42: the store's record counts the attempt; nothing is tried without a valid record. */
static inline int
mapple_aks_try(struct mapple_aks_store *st, struct mapple_aks_rec *r, const void *pw, size_t len, uint64_t now,
    uint64_t *wait)
{
	*wait = 0;
	if (!st->valid) {
		return MAPPLE_AKS_REFUSED;
	}
	*r = st->rec;
	return mapple_aks_check(r, pw, len, now, wait);
}

/*
 * 15: stage a new passcode (newlen > 0) or its removal (newlen == 0) for handle, after checking the old one
 * against *r (a copy of the record that counts the attempt). Only an unlocked, valid store with no change
 * already staged takes one; clear to clear is refused.
 */
static inline int
mapple_aks_stage(struct mapple_aks_store *st, struct mapple_aks_rec *r, const void *old, size_t oldlen,
    const void *pw, size_t newlen, const uint8_t salt[MAPPLE_AKS_SALT_LEN], uint64_t now, uint64_t handle, int pid,
    uint64_t *wait)
{
	int ret;

	*wait = 0;
	*r = st->rec;
	if (!st->valid || st->locked || st->staged || (!st->rec.has && newlen == 0)) {
		return MAPPLE_AKS_REFUSED;
	}
	ret = mapple_aks_check(r, old, oldlen, now, wait);
	if (ret != MAPPLE_AKS_OK) {
		return ret;
	}
	st->stage = *r;
	st->stage.has = newlen > 0;
	st->stage.iter = MAPPLE_AKS_ITERATIONS;
	if (st->stage.has) {
		memcpy(st->stage.salt, salt, sizeof(st->stage.salt));
		mapple_aks_derive(pw, newlen, st->stage.salt, sizeof(st->stage.salt), st->stage.iter, st->stage.hash);
	} else {
		cc_clear(sizeof(st->stage.salt), st->stage.salt);
		cc_clear(sizeof(st->stage.hash), st->stage.hash);
	}
	st->staged = true;
	st->serialized = false;
	st->stage_handle = handle;
	st->stage_pid = pid;
	st->stage_gen = st->rec.gen;
	return MAPPLE_AKS_OK;
}

/* 3 on the staged handle. */
static inline bool
mapple_aks_serialize(struct mapple_aks_store *st, uint64_t handle)
{
	if (!st->staged || handle != st->stage_handle) {
		return false;
	}
	st->serialized = true;
	return true;
}

/*
 * 5 on the staged handle: the record to write durably before answering, under the next generation. The same
 * process, serialized, still unlocked, no delay running and no commit since the stage.
 */
static inline int
mapple_aks_commit(struct mapple_aks_store *st, uint64_t handle, int pid, uint64_t now, struct mapple_aks_rec *out)
{
	if (!st->valid || !st->staged || !st->serialized || st->locked || handle != st->stage_handle ||
	    pid != st->stage_pid || st->rec.gen != st->stage_gen || st->rec.until > now) {
		return MAPPLE_AKS_REFUSED;
	}
	*out = st->stage;
	out->gen = st->rec.gen + 1;
	out->failed = 0;
	out->until = 0;
	return MAPPLE_AKS_OK;
}

/* After 5's write: written (the new record) or not (the old one stays). Either way the stage is gone. */
static inline void
mapple_aks_committed(struct mapple_aks_store *st, const struct mapple_aks_rec *r)
{
	if (r != NULL) {
		st->rec = *r;
	}
	cc_clear(sizeof(st->stage), &st->stage);
	st->staged = st->serialized = false;
}

/* The first item of aks_pack_data's buffer: u32 count, then u32 length + bytes padded to 4, per item. */
static inline bool
mapple_aks_first_item(const uint8_t *buf, size_t len, const uint8_t **item, uint32_t *itemlen)
{
	uint32_t count, n;

	if (len < 8) {
		return false;
	}
	memcpy(&count, buf, 4);
	memcpy(&n, buf + 4, 4);
	if (count < 1 || n > len - 8) {
		return false;
	}
	*item = buf + 8;
	*itemlen = n;
	return true;
}

#endif /* _MAPPLE_KEYSTORE_PASSCODE_H */
