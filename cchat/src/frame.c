#include <string.h>
#include "chat.h"

void put16(uint8_t *p, uint16_t v)
{
    p[0] = v >> 8;
    p[1] = v & 0xFF;
}

void put32(uint8_t *p, uint32_t v)
{
    put16(p, v >> 16);
    put16(p + 2, v & 0xFFFF);
}

uint16_t get16(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}

uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)get16(p) << 16) | get16(p + 2);
}

size_t frame_pack(const frame *f, uint8_t *out)
{
    put16(out + 0, FRAME_MAGIC);
    out[2] = f->type;
    put16(out + 3, f->len);
    memcpy(out + FRAME_HDR, f->payload, f->len);
    return FRAME_HDR + f->len;
}

// returns bytes used, 0 if the frame is not complete yet, -1 if broken
int frame_unpack(const uint8_t *buf, size_t avail, frame *f)
{
    if (avail < FRAME_HDR)
        return 0;
    if (get16(buf + 0) != FRAME_MAGIC)
        return -1;
    f->type = buf[2];
    f->len = get16(buf + 3);
    if (f->len > MAX_PAYLOAD)
        return -1;
    if (avail < (size_t)(FRAME_HDR + f->len))
        return 0;
    memcpy(f->payload, buf + FRAME_HDR, f->len);
    return FRAME_HDR + f->len;
}
