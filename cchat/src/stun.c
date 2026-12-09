// Ask a STUN server what our public ip:port is (over tcp, from our chat port).
// That is the address a friend on another network has to /connect to.
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <arpa/inet.h>
#include "chat.h"

#define COOKIE 0x2112A442

static const char *servers[] = { "stun.nextcloud.com", "stun.voip.blackberry.com" };

static bool read_n(int fd, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 1500) <= 0)
            return false;
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0)
            return false;
        got += r;
    }
    return true;
}

static int connect_to(const char *host, uint16_t my_port)
{
    struct addrinfo hints = {0}, *res;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, "3478", &hints, &res) != 0)
        return -1;

    int fd = net_socket(AF_INET, my_port);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    // non blocking connect so we wait max 1.5s
    fcntl(fd, F_SETFL, O_NONBLOCK);
    connect(fd, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);

    struct pollfd p = { fd, POLLOUT, 0 };
    int err = 1;
    socklen_t len = sizeof(err);
    if (poll(&p, 1, 1500) <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) || err) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, 0);
    return fd;
}

static bool ask(app *a, int fd)
{
    uint8_t req[20], resp[512];

    // binding request: type 1, length 0, magic cookie, random 12 byte id
    put16(req, 0x0001);
    put16(req + 2, 0);
    put32(req + 4, COOKIE);
    randombytes_buf(req + 8, 12);
    if (send(fd, req, 20, MSG_NOSIGNAL) != 20)
        return false;

    if (!read_n(fd, resp, 20) || get16(resp) != 0x0101 || memcmp(resp + 8, req + 8, 12))
        return false;
    size_t body = get16(resp + 2);
    if (body > sizeof(resp) - 20 || !read_n(fd, resp + 20, body))
        return false;

    // look for XOR-MAPPED-ADDRESS (0x0020), port and ip are xor'ed with the cookie
    size_t o = 20;
    while (o + 4 <= 20 + body) {
        uint16_t type = get16(resp + o);
        uint16_t len = get16(resp + o + 2);
        uint8_t *v = resp + o + 4;
        if (type == 0x0020 && len >= 8 && v[1] == 1) {
            struct sockaddr_in *sa = (struct sockaddr_in *)&a->public_addr;
            memset(&a->public_addr, 0, sizeof(a->public_addr));
            sa->sin_family = AF_INET;
            sa->sin_port = htons(get16(v + 2) ^ (COOKIE >> 16));
            sa->sin_addr.s_addr = htonl(get32(v + 4) ^ COOKIE);
            return true;
        }
        o += 4 + ((len + 3) & ~3);   // values are padded to 4 bytes
    }
    return false;
}

bool stun_lookup(app *a)
{
    if (a->stun_fd >= 0)
        close(a->stun_fd);
    a->stun_fd = -1;
    a->have_public = false;

    for (int i = 0; i < 2; i++) {
        int fd = connect_to(servers[i], a->port);
        if (fd < 0)
            continue;
        if (ask(a, fd)) {
            a->stun_fd = fd;   // don't close, keeps the router mapping alive
            a->have_public = true;
            return true;
        }
        close(fd);
    }
    return false;
}
