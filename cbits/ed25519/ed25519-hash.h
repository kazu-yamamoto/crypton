#include <crypton_sha512.h>
typedef struct sha512_ctx ed25519_hash_context;

static void
ed25519_hash_init(ed25519_hash_context *ctx) {
	crypton_sha512_init(ctx);
}

static void
ed25519_hash_update(ed25519_hash_context *ctx, const uint8_t *in, size_t inlen) {
	/* crypton_sha512_update takes a uint32_t, so a longer input goes in pieces */
	const uint32_t max = (uint32_t) 1 << 30;

	for (; inlen > max; in += max, inlen -= max)
		crypton_sha512_update(ctx, in, max);
	crypton_sha512_update(ctx, in, (uint32_t) inlen);
}

static void
ed25519_hash_final(ed25519_hash_context *ctx, uint8_t *hash) {
	crypton_sha512_finalize(ctx, hash);
}

static void
ed25519_hash(uint8_t *hash, const uint8_t *in, size_t inlen) {
	ed25519_hash_context ctx;
	crypton_sha512_init(&ctx);
	ed25519_hash_update(&ctx, in, inlen);
	crypton_sha512_finalize(&ctx, hash);
	memset(&ctx, 0, sizeof(ctx));
}
