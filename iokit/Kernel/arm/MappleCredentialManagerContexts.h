/*
 * Contexts of the built-in AppleCredentialManager. LocalAuthentication keeps
 * the passcode the user just typed in a context so Settings can read it back
 * for the change ("externalize"); that is all this answers. The passcode is
 * accepted only when the key store's check passes, with its counting and
 * delays, and is wiped when the context goes. Nothing here is hardware-bound:
 * no Secure Enclave, no biometry, no ratchet; every other command fails.
 *
 * libACM's request: u32 'DRCS', u8 command, u8 0, u8 arg, u8 0, payload.
 * The call's return value is the ACM status.
 */
#ifndef _MAPPLE_CREDENTIAL_MANAGER_CONTEXTS_H
#define _MAPPLE_CREDENTIAL_MANAGER_CONTEXTS_H

#define MAPPLE_ACM_MAGIC        0x53435244u     /* "DRCS" */
#define MAPPLE_ACM_CONTEXTS     16
#define MAPPLE_ACM_SECRET_MAX   0x80

#define MAPPLE_ACM_OK           0
#define MAPPLE_ACM_BAD          (-3)
#define MAPPLE_ACM_NOMEM        (-4)
#define MAPPLE_ACM_FAIL         (-5)            /* what every unanswered command gets, as with no service */
#define MAPPLE_ACM_NOTFOUND     (-7)

#define MAPPLE_ACM_CREATE       0x24
#define MAPPLE_ACM_DELETE       0x02
#define MAPPLE_ACM_ADD_CRED     0x05
#define MAPPLE_ACM_REMOVE_CRED  0x09
#define MAPPLE_ACM_EXTERNAL     0x13
#define MAPPLE_ACM_GET_PROP     0x21

#define MAPPLE_ACM_CRED_PASSPHRASE      13
#define MAPPLE_ACM_PROP_PASSPHRASE      701
#define MAPPLE_ACM_CRED_HEADER          0x20

struct mapple_acm_ctx {
	uint64_t owner;                 /* the process that made it; 0 = free */
	uint8_t uuid[16];
	uint32_t tracking;
	uint32_t len;                   /* passcode bytes held; 0 = no credential */
	uint8_t secret[MAPPLE_ACM_SECRET_MAX];
};

struct mapple_acm {
	struct mapple_acm_ctx ctx[MAPPLE_ACM_CONTEXTS];
	uint32_t next_tracking;
};

/* the key store's passcode check: 0 when right (and counted like any other attempt) */
typedef int (*mapple_acm_check_fn)(const uint8_t *pw, size_t len);
typedef void (*mapple_acm_random_fn)(void *buf, size_t len);

static inline uint32_t
mapple_acm_u32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline struct mapple_acm_ctx *
mapple_acm_find(struct mapple_acm *a, uint64_t owner, const uint8_t *uuid)
{
	for (int i = 0; i < MAPPLE_ACM_CONTEXTS; i++) {
		if (a->ctx[i].owner == owner && memcmp(a->ctx[i].uuid, uuid, 16) == 0) {
			return &a->ctx[i];
		}
	}
	return NULL;
}

static inline void
mapple_acm_free(struct mapple_acm_ctx *c)
{
	cc_clear(sizeof(*c), c);
}

/* the owner's last connection closed: its contexts go with it */
static inline void
mapple_acm_close(struct mapple_acm *a, uint64_t owner)
{
	for (int i = 0; i < MAPPLE_ACM_CONTEXTS; i++) {
		if (a->ctx[i].owner == owner) {
			mapple_acm_free(&a->ctx[i]);
		}
	}
}

/* One command from owner (nonzero). *outlen is the caller's buffer size in, the reply's length out. */
static inline int
mapple_acm_command(struct mapple_acm *a, uint64_t owner, const uint8_t *in, size_t inlen, uint8_t *out,
    size_t *outlen, mapple_acm_check_fn check, mapple_acm_random_fn random)
{
	size_t room = *outlen;
	struct mapple_acm_ctx *c;

	*outlen = 0;
	if (owner == 0 || inlen < 8 || mapple_acm_u32(in) != MAPPLE_ACM_MAGIC) {
		return MAPPLE_ACM_BAD;
	}
	uint8_t cmd = in[4];
	const uint8_t *p = in + 8;
	size_t n = inlen - 8;

	switch (cmd) {
	case MAPPLE_ACM_CREATE:
		if (room < 0x15) {
			return MAPPLE_ACM_BAD;
		}
		c = NULL;
		for (int i = 0; i < MAPPLE_ACM_CONTEXTS && c == NULL; i++) {
			if (a->ctx[i].owner == 0) {
				c = &a->ctx[i];
			}
		}
		if (c == NULL) {
			return MAPPLE_ACM_NOMEM;
		}
		c->owner = owner;
		random(c->uuid, sizeof(c->uuid));
		if (++a->next_tracking == 0) {
			a->next_tracking = 1;
		}
		c->tracking = a->next_tracking;
		c->len = 0;
		memcpy(out, c->uuid, 16);
		out[16] = 0;
		for (int i = 0; i < 4; i++) {
			out[17 + i] = (uint8_t)(c->tracking >> (8 * i));
		}
		*outlen = 0x15;
		return MAPPLE_ACM_OK;
	case MAPPLE_ACM_DELETE:
		if (n < 16) {
			return MAPPLE_ACM_BAD;
		}
		if ((c = mapple_acm_find(a, owner, p)) != NULL) {
			mapple_acm_free(c);
		}
		return MAPPLE_ACM_OK;
	case MAPPLE_ACM_EXTERNAL:
		if (n < 16) {
			return MAPPLE_ACM_BAD;
		}
		return mapple_acm_find(a, owner, p) != NULL ? MAPPLE_ACM_OK : MAPPLE_ACM_NOTFOUND;
	case MAPPLE_ACM_ADD_CRED: {
		/* uuid, credential header (type @0), u32 length, passcode bytes; scope after */
		const size_t body = 16 + MAPPLE_ACM_CRED_HEADER;
		if (n < body + 4 || mapple_acm_u32(p + 16) != MAPPLE_ACM_CRED_PASSPHRASE) {
			return MAPPLE_ACM_FAIL;
		}
		uint32_t len = mapple_acm_u32(p + body);
		if (len == 0 || len > MAPPLE_ACM_SECRET_MAX || body + 4 + len > n) {
			return MAPPLE_ACM_BAD;
		}
		if ((c = mapple_acm_find(a, owner, p)) == NULL) {
			return MAPPLE_ACM_NOTFOUND;
		}
		if (check(p + body + 4, len) != 0) {
			return MAPPLE_ACM_FAIL;
		}
		cc_clear(sizeof(c->secret), c->secret);
		memcpy(c->secret, p + body + 4, len);
		c->len = len;
		return MAPPLE_ACM_OK;
	}
	case MAPPLE_ACM_REMOVE_CRED:
		if (n < 16) {
			return MAPPLE_ACM_BAD;
		}
		if ((c = mapple_acm_find(a, owner, p)) == NULL) {
			return MAPPLE_ACM_NOTFOUND;
		}
		cc_clear(sizeof(c->secret), c->secret);
		c->len = 0;
		return MAPPLE_ACM_OK;
	case MAPPLE_ACM_GET_PROP:
		if (n < 0x18) {
			return MAPPLE_ACM_BAD;
		}
		c = mapple_acm_find(a, owner, p);
		if (c == NULL || c->len == 0 || mapple_acm_u32(p + 16) != MAPPLE_ACM_CRED_PASSPHRASE ||
		    mapple_acm_u32(p + 20) != MAPPLE_ACM_PROP_PASSPHRASE) {
			return MAPPLE_ACM_NOTFOUND;
		}
		if (room < c->len) {
			return MAPPLE_ACM_BAD;
		}
		memcpy(out, c->secret, c->len);
		*outlen = c->len;
		return MAPPLE_ACM_OK;
	default:
		return MAPPLE_ACM_FAIL;
	}
}

#endif /* _MAPPLE_CREDENTIAL_MANAGER_CONTEXTS_H */
