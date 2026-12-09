// LAN discovery: every 2s broadcast "name, id, tcp port" on udp 47001
// and listen for the same from others.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include "chat.h"

int beacon_open(void)
{
    int on = 1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;

    // needed so 2 programs on the same pc can both bind 47001
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));

    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(BEACON_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

static void send_to(int fd, uint8_t *buf, size_t len, struct in_addr ip)
{
    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_port = htons(BEACON_PORT);
    to.sin_addr = ip;
    sendto(fd, buf, len, 0, (struct sockaddr *)&to, sizeof(to));
}

void beacon_send(app *a)
{
    frame f;
    uint8_t buf[FRAME_HDR + MAX_PAYLOAD];
    size_t nlen = strlen(a->name);

    f.type = FRAME_BEACON;
    put32(f.payload, a->id);
    put16(f.payload + 4, a->port);
    memcpy(f.payload + 6, a->name, nlen);
    f.len = 6 + nlen;
    size_t n = frame_pack(&f, buf);

    struct in_addr all = { htonl(INADDR_BROADCAST) };
    send_to(a->beacon_fd, buf, n, all);

    // some networks drop 255.255.255.255, so also send to each interface's
    // broadcast address (skip docker, nobody else can reach it)
    struct ifaddrs *ifs, *it;
    if (getifaddrs(&ifs) != 0)
        return;
    for (it = ifs; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(it->ifa_flags & IFF_BROADCAST) || !it->ifa_broadaddr)
            continue;
        if (!strncmp(it->ifa_name, "docker", 6) || !strncmp(it->ifa_name, "br-", 3))
            continue;
        send_to(a->beacon_fd, buf, n, ((struct sockaddr_in *)it->ifa_broadaddr)->sin_addr);
    }
    freeifaddrs(ifs);
}

static found *find_slot(app *a, const char *name)
{
    found *empty = NULL;
    for (int i = 0; i < MAX_FOUND; i++) {
        if (a->found[i].used && !strcmp(a->found[i].name, name))
            return &a->found[i];
        if (!a->found[i].used && !empty)
            empty = &a->found[i];
    }
    return empty;
}

void beacon_recv(app *a)
{
    uint8_t buf[FRAME_HDR + MAX_PAYLOAD];
    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    frame f;
    ssize_t n;
    char s[64];

    while ((n = recvfrom(a->beacon_fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&from, &fromlen)) > 0) {
        fromlen = sizeof(from);
        if (frame_unpack(buf, n, &f) <= 0 || f.type != FRAME_BEACON)
            continue;
        if (f.len < 7 || f.len > 6 + MAX_NAME)
            continue;

        uint32_t id = get32(f.payload);
        if (id == a->id)
            continue;   // our own beacon

        char name[MAX_NAME + 1];
        memcpy(name, f.payload + 6, f.len - 6);
        name[f.len - 6] = '\0';

        found *p = find_slot(a, name);
        if (!p || (p->used && p->id == id))
            continue;   // list full, or we already know them

        bool restarted = p->used;   // same name, new id
        p->used = true;
        p->id = id;
        strcpy(p->name, name);
        p->addr = from;   // their ip...
        p->addr.sin_port = htons(get16(f.payload + 4));   // ...and their tcp port
        if (restarted)
            continue;

        addr_str((struct sockaddr_storage *)&p->addr, s, sizeof(s));
        say("-- found %s at %s, type /connect %s", p->name, s, p->name);
    }
}
