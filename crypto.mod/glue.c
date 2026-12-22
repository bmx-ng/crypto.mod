/*
 * Copyright (c) 2019-2022 Bruce A Henderson
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include "hydrogen.h"
#include "brl.mod/blitz.mod/blitz.h"

_Static_assert(hydro_kx_N_PACKET1BYTES == 48 && hydro_kx_KK_PACKET1BYTES == 48 &&
               hydro_kx_KK_PACKET2BYTES == 48 && hydro_kx_XX_PACKET1BYTES == 48 &&
               hydro_kx_XX_PACKET2BYTES == 96 && hydro_kx_XX_PACKET3BYTES == 64,
               "Update the managed KX constants after a native packet-size change");

static uint8_t *bmx_hydro_array(BBArray *array, int length) {
    if (array == NULL || array->dims != 1 || array->data_size != 1 || array->scales[0] != length) {
        bbExThrowCString("Unexpected cryptographic buffer size");
    }
    return (uint8_t *)BBARRAYDATA(array, 1);
}

static int bmx_hydro_session_result(uint8_t *rx, uint8_t *tx,
                                  hydro_kx_session_keypair *session, int result) {
    if (result == 0) {
        memcpy(rx, session->rx, hydro_kx_SESSIONKEYBYTES);
        memcpy(tx, session->tx, hydro_kx_SESSIONKEYBYTES);
    } else {
        hydro_memzero(rx, hydro_kx_SESSIONKEYBYTES);
        hydro_memzero(tx, hydro_kx_SESSIONKEYBYTES);
    }
    hydro_memzero(session, sizeof(*session));
    return result == 0;
}

_Static_assert(hydro_hash_CONTEXTBYTES == 8 && hydro_secretbox_CONTEXTBYTES == 8 &&
               hydro_sign_CONTEXTBYTES == 8 && hydro_pwhash_CONTEXTBYTES == 8,
               "Review the context binding after a native context-size change");

static void bmx_hydro_context(BBString *text, char context[8]) {
    if (text == NULL || text->length < 1 || text->length > 8) {
        bbExThrowCString("Context must contain 1 to 8 UTF-8 bytes without NUL");
    }
    size_t length;
    unsigned char *bytes = bbStringToUTF8StringLen(text, &length);
    if (length < 1 || length > 8 || memchr(bytes, 0, length) != NULL) {
        bbMemFree(bytes);
        bbExThrowCString("Context must contain 1 to 8 UTF-8 bytes without NUL");
    }
    memset(context, 0, 8);
    memcpy(context, bytes, length);
    bbMemFree(bytes);
}

void bmx_hydro_hash_keygen(uint8_t * key) {
	hydro_hash_keygen(key);
}

hydro_hash_state * bmx_hydro_hash_init(BBString * context, uint8_t * key) {
	char c[8];
	bmx_hydro_context(context, c);
	hydro_hash_state * state = malloc(sizeof(hydro_hash_state));
	if (state == NULL) bbExThrowCString("Unable to allocate hash state");
	int res = hydro_hash_init(state, c, key);
	if (res != 0) { free(state); return NULL; }
	return state;
}

int bmx_hydro_hash_update(hydro_hash_state * state, void * in, size_t inLen) {
	if (state == NULL) return -1;
	return hydro_hash_update(state, in, inLen);
}

int bmx_hydro_hash_final(hydro_hash_state * state, uint8_t * out, size_t outLen) {
	if (state == NULL) return -1;
	return hydro_hash_final(state, out, outLen);
}

void bmx_hydro_hash_state_free(hydro_hash_state * state) {
	free(state);
}

int bmx_hydro_hash_hash(uint8_t * out, size_t outLen, uint8_t * in, size_t inLen, BBString * context, uint8_t * key) {
	char c[8];
	bmx_hydro_context(context, c);
	int res = hydro_hash_hash(out, outLen, in, inLen, c, key);
	return res;
}

// --------------------------------------------------------

void bmx_hydro_secretbox_keygen(uint8_t * key) {
	hydro_secretbox_keygen(key);
}

int bmx_hydro_secretbox_encrypt(uint8_t * c, const void * m, size_t mLen, uint64_t msgId, BBString * context, BBArray * key) {
	uint8_t * keyBytes = bmx_hydro_array(key, hydro_secretbox_KEYBYTES);
	char ctx[8];
	bmx_hydro_context(context, ctx);
	int res = hydro_secretbox_encrypt(c, m, mLen, msgId, ctx, keyBytes);
	return res == 0;
}

int bmx_hydro_secretbox_decrypt(void * m, const uint8_t * c, size_t cLen, uint64_t msgId, BBString * context, BBArray * key) {
	uint8_t * keyBytes = bmx_hydro_array(key, hydro_secretbox_KEYBYTES);
	char ctx[8];
	bmx_hydro_context(context, ctx);
	int res = hydro_secretbox_decrypt(m, c, cLen, msgId, ctx, keyBytes);
	return res == 0;
}

void bmx_hydro_secretbox_probe_create(uint8_t * probe, uint8_t * c, size_t cLen, BBString * context, BBArray * key) {
	if (cLen < hydro_secretbox_HEADERBYTES || c == NULL || probe == NULL) {
		bbExThrowCString("Ciphertext is shorter than the secretbox header");
	}
	uint8_t * keyBytes = bmx_hydro_array(key, hydro_secretbox_KEYBYTES);
	char ctx[8];
	bmx_hydro_context(context, ctx);
	hydro_secretbox_probe_create(probe, c, cLen, ctx, keyBytes);
}

int bmx_hydro_secretbox_probe_verify(uint8_t * probe, const uint8_t * c, size_t cLen, BBString * context, BBArray * key) {
	uint8_t * keyBytes = bmx_hydro_array(key, hydro_secretbox_KEYBYTES);
	char ctx[8];
	bmx_hydro_context(context, ctx);
	int res = hydro_secretbox_probe_verify(probe, c, cLen, ctx, keyBytes);
	return res == 0;	
}

// --------------------------------------------------------

void bmx_hydro_pwhash_keygen(uint8_t * key) {
	hydro_pwhash_keygen(key);
}

int bmx_hydro_pwhash_create(uint8_t * stored, BBString * password, uint8_t * masterKey, uint64_t opsLimit, size_t memLimit, int threads) {
	size_t passwordLen;
	unsigned char * p = bbStringToUTF8StringLen(password, &passwordLen);
	int res = hydro_pwhash_create(stored, (const char *)p, passwordLen, masterKey, opsLimit, memLimit, threads);
	hydro_memzero(p, passwordLen + 1);
	bbMemFree(p);
	return res == 0;
}

int bmx_hydro_pwhash_verify(uint8_t * stored, BBString * password, uint8_t * masterKey, uint64_t opsLimitMax, size_t memLimitMax, int threadsMax) {
	size_t passwordLen;
	unsigned char * p = bbStringToUTF8StringLen(password, &passwordLen);
	int res = hydro_pwhash_verify(stored, (const char *)p, passwordLen, masterKey, opsLimitMax, memLimitMax, threadsMax);
	hydro_memzero(p, passwordLen + 1);
	bbMemFree(p);
	return res == 0;
}

int bmx_hydro_pwhash_derive_static_key(uint8_t * staticKey, size_t staticKeyLen, uint8_t * stored, BBString * password, BBString * context, uint8_t * masterKey, uint64_t opsLimit, size_t memLimit, int threads) {
	char c[8];
	bmx_hydro_context(context, c);
	size_t passwordLen;
	unsigned char * p = bbStringToUTF8StringLen(password, &passwordLen);
	int res = hydro_pwhash_derive_static_key(staticKey, staticKeyLen, stored, (const char *)p, passwordLen, c, masterKey, opsLimit, memLimit, threads);
	hydro_memzero(p, passwordLen + 1);
	bbMemFree(p);
	return res == 0;
}

int bmx_hydro_pwhash_reencrypt(uint8_t * stored, uint8_t * masterKey, uint8_t * newMasterKey) {
	return hydro_pwhash_reencrypt(stored, masterKey, newMasterKey) == 0;
}

int bmx_hydro_pwhash_upgrade(uint8_t * stored, uint8_t * masterKey, uint64_t opsLimit, size_t memLimit, int threads) {
	return hydro_pwhash_upgrade(stored, masterKey, opsLimit, memLimit, threads) == 0;
}

int bmx_hydro_pwhash_deterministic(uint8_t * h, size_t hLen, BBString * password, BBString * context, uint8_t * masterKey, uint64_t opsLimit, size_t memLimit, int threads) {
	char c[8];
	bmx_hydro_context(context, c);
	size_t passwordLen;
	unsigned char * p = bbStringToUTF8StringLen(password, &passwordLen);
	int res = hydro_pwhash_deterministic(h, hLen, (const char *)p, passwordLen, c, masterKey, opsLimit, memLimit, threads);
	hydro_memzero(p, passwordLen + 1);
	bbMemFree(p);
	return res == 0;
}

// --------------------------------------------------------

void bmx_hydro_sign_keygen(uint8_t * secretKey, uint8_t * publicKey) {
	hydro_sign_keypair key_pair;
	hydro_sign_keygen(&key_pair);
	memcpy(secretKey, key_pair.sk, hydro_sign_SECRETKEYBYTES);
	memcpy(publicKey, key_pair.pk, hydro_sign_PUBLICKEYBYTES);
}

int bmx_hydro_sign_create(uint8_t * csig, void * m, size_t mLen, BBString * context, uint8_t * sk) {
	char c[8];
	bmx_hydro_context(context, c);
	int res = hydro_sign_create(csig, m, mLen, c, sk);
	return res == 0;
}

int bmx_hydro_sign_verify(uint8_t * csig, void * m, size_t mLen, BBString * context, uint8_t * pk) {
	char c[8];
	bmx_hydro_context(context, c);
	int res = hydro_sign_verify(csig, m, mLen, c, pk);
	return res == 0;
}

hydro_sign_state * bmx_hydro_sign_init(BBString * context) {
	char c[8];
	bmx_hydro_context(context, c);
	hydro_sign_state * state = malloc(sizeof(hydro_sign_state));
	if (state == NULL) bbExThrowCString("Unable to allocate signature state");
	int res = hydro_sign_init(state, c);
	if (res != 0) { free(state); return NULL; }
	return state;
}

void bmx_hydro_sign_state_free(hydro_sign_state * state) {
	free(state);
}

int bmx_hydro_sign_update(hydro_sign_state * state, const void * m, size_t mLen) {
	return hydro_sign_update(state, m, mLen) == 0;
}

int bmx_hydro_sign_final_create(hydro_sign_state * state, uint8_t * csig, uint8_t * sk) {
	return hydro_sign_final_create(state, csig, sk) == 0;
}

int bmx_hydro_sign_final_verify(hydro_sign_state * state, uint8_t * csig, uint8_t * pk) {
	return hydro_sign_final_verify(state, csig, pk) == 0;
}

// --------------------------------------------------------

void bmx_hydro_kx_keygen(uint8_t * secretKey, uint8_t * publicKey) {
	hydro_kx_keypair key_pair;
	hydro_kx_keygen(&key_pair);
	memcpy(secretKey, key_pair.sk, hydro_kx_SECRETKEYBYTES);
	memcpy(publicKey, key_pair.pk, hydro_kx_PUBLICKEYBYTES);
}

int bmx_hydro_kx_n_1(BBArray * rx, BBArray * tx, BBArray * packet1, uint8_t * preSharedKey, BBArray * publicKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_N_PACKET1BYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	hydro_kx_session_keypair session = {0};
	
	int res = hydro_kx_n_1(&session, packet1_bytes, preSharedKey, publicKey_bytes);
	
	if (res != 0) hydro_memzero(packet1_bytes, hydro_kx_N_PACKET1BYTES);
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}

int bmx_hydro_kx_n_2(BBArray * rx, BBArray * tx, BBArray * packet1, uint8_t * preSharedKey, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_N_PACKET1BYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	hydro_kx_session_keypair session = {0};

	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);
	
	int res = hydro_kx_n_2(&session, packet1_bytes, preSharedKey, &kp);
	
	hydro_memzero(&kp, sizeof(kp));
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}

hydro_kx_state * bmx_hydro_kx_state_new() {
	hydro_kx_state * state = calloc(1, sizeof(hydro_kx_state));
	return state;
}

void bmx_hydro_kx_state_free(hydro_kx_state * state) {
	if (state != NULL) hydro_memzero(state, sizeof(*state));
	free(state);
}

int bmx_hydro_kx_kk_1(hydro_kx_state * state, BBArray * packet1, BBArray * peerPublicKey, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_KK_PACKET1BYTES);
	uint8_t * peerPublicKey_bytes = bmx_hydro_array(peerPublicKey, hydro_kx_PUBLICKEYBYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);

	int res = hydro_kx_kk_1(state, packet1_bytes, peerPublicKey_bytes, &kp);
	hydro_memzero(&kp, sizeof(kp));
	if (res != 0) hydro_memzero(packet1_bytes, hydro_kx_KK_PACKET1BYTES);
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return res == 0;
}

int bmx_hydro_kx_kk_2(BBArray * rx, BBArray * tx, BBArray * packet2, BBArray * packet1, BBArray * peerPublicKey, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * packet2_bytes = bmx_hydro_array(packet2, hydro_kx_KK_PACKET2BYTES);
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_KK_PACKET1BYTES);
	uint8_t * peerPublicKey_bytes = bmx_hydro_array(peerPublicKey, hydro_kx_PUBLICKEYBYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	hydro_kx_session_keypair session = {0};

	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);

	int res = hydro_kx_kk_2(&session, packet2_bytes, packet1_bytes, peerPublicKey_bytes, &kp);

	hydro_memzero(&kp, sizeof(kp));
	if (res != 0) hydro_memzero(packet2_bytes, hydro_kx_KK_PACKET2BYTES);
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}

int bmx_hydro_kx_kk_3(hydro_kx_state * state, BBArray * rx, BBArray * tx, BBArray * packet2, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * packet2_bytes = bmx_hydro_array(packet2, hydro_kx_KK_PACKET2BYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	hydro_kx_session_keypair session = {0};

	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);

	int res = hydro_kx_kk_3(state, &session, packet2_bytes, &kp);

	hydro_memzero(&kp, sizeof(kp));
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}

int bmx_hydro_kx_xx_1(hydro_kx_state * state, BBArray * packet1, uint8_t * preSharedKey) {
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_XX_PACKET1BYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	int res = hydro_kx_xx_1(state, packet1_bytes, preSharedKey);
	if (res != 0) hydro_memzero(packet1_bytes, hydro_kx_XX_PACKET1BYTES);
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return res == 0;
}

int bmx_hydro_kx_xx_2(hydro_kx_state * state, BBArray * packet2, BBArray * packet1, uint8_t * preSharedKey, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * packet2_bytes = bmx_hydro_array(packet2, hydro_kx_XX_PACKET2BYTES);
	uint8_t * packet1_bytes = bmx_hydro_array(packet1, hydro_kx_XX_PACKET1BYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);

	int res = hydro_kx_xx_2(state, packet2_bytes, packet1_bytes, preSharedKey, &kp);
	hydro_memzero(&kp, sizeof(kp));
	if (res != 0) hydro_memzero(packet2_bytes, hydro_kx_XX_PACKET2BYTES);
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return res == 0;
}

int bmx_hydro_kx_xx_3(hydro_kx_state * state, BBArray * rx, BBArray * tx, BBArray * packet3, BBArray * peerPublicKey, BBArray * packet2, uint8_t * preSharedKey, BBArray * secretKey, BBArray * publicKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * packet3_bytes = bmx_hydro_array(packet3, hydro_kx_XX_PACKET3BYTES);
	uint8_t * peerPublicKey_bytes = bmx_hydro_array(peerPublicKey, hydro_kx_PUBLICKEYBYTES);
	uint8_t * packet2_bytes = bmx_hydro_array(packet2, hydro_kx_XX_PACKET2BYTES);
	uint8_t * secretKey_bytes = bmx_hydro_array(secretKey, hydro_kx_SECRETKEYBYTES);
	uint8_t * publicKey_bytes = bmx_hydro_array(publicKey, hydro_kx_PUBLICKEYBYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	uint8_t peerPublicKeyResult[hydro_kx_PUBLICKEYBYTES] = {0};
	hydro_kx_session_keypair session = {0};

	hydro_kx_keypair kp;
	memcpy(kp.pk, publicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	memcpy(kp.sk, secretKey_bytes, hydro_kx_SECRETKEYBYTES);

	int res = hydro_kx_xx_3(state, &session, packet3_bytes, peerPublicKeyResult, packet2_bytes, preSharedKey, &kp);
	

	if (res == 0) memcpy(peerPublicKey_bytes, peerPublicKeyResult, sizeof(peerPublicKeyResult));
	else hydro_memzero(peerPublicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	hydro_memzero(peerPublicKeyResult, sizeof(peerPublicKeyResult));
	hydro_memzero(&kp, sizeof(kp));
	if (res != 0) hydro_memzero(packet3_bytes, hydro_kx_XX_PACKET3BYTES);
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}

int bmx_hydro_kx_xx_4(hydro_kx_state * state, BBArray * rx, BBArray * tx, BBArray * peerPublicKey, BBArray * packet3, uint8_t * preSharedKey) {
	uint8_t * rx_bytes = bmx_hydro_array(rx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * tx_bytes = bmx_hydro_array(tx, hydro_kx_SESSIONKEYBYTES);
	uint8_t * peerPublicKey_bytes = bmx_hydro_array(peerPublicKey, hydro_kx_PUBLICKEYBYTES);
	uint8_t * packet3_bytes = bmx_hydro_array(packet3, hydro_kx_XX_PACKET3BYTES);
	if (state == NULL) bbExThrowCString("Key exchange requires a live state");
	uint8_t peerPublicKeyResult[hydro_kx_PUBLICKEYBYTES] = {0};
	hydro_kx_session_keypair session = {0};

	int res = hydro_kx_xx_4(state, &session, peerPublicKeyResult, packet3_bytes, preSharedKey);
	

	if (res == 0) memcpy(peerPublicKey_bytes, peerPublicKeyResult, sizeof(peerPublicKeyResult));
	else hydro_memzero(peerPublicKey_bytes, hydro_kx_PUBLICKEYBYTES);
	hydro_memzero(peerPublicKeyResult, sizeof(peerPublicKeyResult));
	if (res != 0) hydro_memzero(state, sizeof(*state));
	return bmx_hydro_session_result(rx_bytes, tx_bytes, &session, res);
}
