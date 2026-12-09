// make test - checks frame packing and encryption
#include <stdio.h>
#include <string.h>
#include "chat.h"

uint64_t now_ms(void) { return 0; }
void say(const char *fmt, ...) { (void)fmt; }

int fails = 0;
#define CHECK(x) if (!(x)) { printf("failed line %d: %s\n", __LINE__, #x); fails++; }

int main(void)
{
    uint8_t buf[FRAME_HDR + MAX_PAYLOAD];
    frame f, g;

    // frame round trip
    f.type = FRAME_TEXT;
    f.len = 5;
    memcpy(f.payload, "hello", 5);
    int n = frame_pack(&f, buf);
    CHECK(n == FRAME_HDR + 5);
    CHECK(frame_unpack(buf, n, &g) == n);
    CHECK(g.type == FRAME_TEXT && g.len == 5 && !memcmp(g.payload, "hello", 5));
    CHECK(frame_unpack(buf, n - 1, &g) == 0);   // incomplete
    buf[0] = 0;
    CHECK(frame_unpack(buf, n, &g) == -1);      // bad magic

    // encryption
    if (sodium_init() < 0)
        return 1;
    keypair ka, kb;
    session sa, sb;
    uint8_t ct[64], pt[64];
    sec_keys(&ka);
    sec_keys(&kb);
    CHECK(sec_start(&sa, &ka, kb.pk));
    CHECK(sec_start(&sb, &kb, ka.pk));

    int clen = sec_seal(&sa, (uint8_t *)"secret", 6, ct);
    CHECK(clen == 6 + TAG_BYTES);
    CHECK(memmem(ct, clen, "secret", 6) == NULL);
    CHECK(sec_open(&sb, ct, clen, pt) == 6 && !memcmp(pt, "secret", 6));
    CHECK(sec_open(&sb, ct, clen, pt) == -1);   // same message again = replay

    clen = sec_seal(&sa, (uint8_t *)"second", 6, ct);
    ct[0] ^= 1;
    CHECK(sec_open(&sb, ct, clen, pt) == -1);   // changed

    printf(fails ? "%d tests failed\n" : "ok\n", fails);
    return fails != 0;
}
