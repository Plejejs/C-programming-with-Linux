#include <string.h>
#include "chat.h"

// new keys every time the program starts
void sec_keys(keypair *k)
{
    crypto_kx_keypair(k->pk, k->sk);
}

// make the shared keys from my secret key and their public key.
// crypto_kx wants one side to be "client", we pick the smaller public key.
bool sec_start(session *s, const keypair *me, const uint8_t *peer_pk)
{
    int cmp = memcmp(me->pk, peer_pk, KEY_BYTES);

    memset(s, 0, sizeof(*s));
    if (cmp < 0)
        return crypto_kx_client_session_keys(s->rx, s->tx, me->pk, me->sk, peer_pk) == 0;
    if (cmp > 0)
        return crypto_kx_server_session_keys(s->rx, s->tx, me->pk, me->sk, peer_pk) == 0;
    return false;   // same key = connected to ourselves
}

// nonce is just the message number, both sides count the same since tcp keeps order
static void make_nonce(uint8_t nonce[24], uint64_t n)
{
    memset(nonce, 0, 24);
    for (int i = 0; i < 8; i++)
        nonce[i] = (n >> (8 * i)) & 0xFF;
}

int sec_seal(session *s, const uint8_t *msg, size_t len, uint8_t *out)
{
    uint8_t nonce[24];
    unsigned long long outlen;

    make_nonce(nonce, s->tx_count++);
    crypto_aead_xchacha20poly1305_ietf_encrypt(out, &outlen, msg, len, NULL, 0,
                                               NULL, nonce, s->tx);
    return outlen;
}

// -1 if someone changed the message (or replayed an old one)
int sec_open(session *s, const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t nonce[24];
    unsigned long long outlen;

    make_nonce(nonce, s->rx_count);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(out, &outlen, NULL, in, len,
                                                   NULL, 0, nonce, s->rx) != 0)
        return -1;
    s->rx_count++;
    return outlen;
}
