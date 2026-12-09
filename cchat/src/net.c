// TCP connections between the chat programs.
//
// We listen on our port AND dial out from the same port (SO_REUSEPORT).
// That's what makes connecting across two routers possible: if both sides
// connect() to each other's public ip:port at the same time, each SYN opens
// a hole in its own router and the connection goes through (TCP simultaneous
// open). If it fails we just try again every 2 seconds for 30 seconds.
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <netdb.h>
#include <arpa/inet.h>
#include "chat.h"

const char *addr_str(const struct sockaddr_storage *sa, char *buf, size_t n)
{
    char ip[INET6_ADDRSTRLEN];
    if (sa->ss_family == AF_INET) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof(ip));
        snprintf(buf, n, "%s:%d", ip, ntohs(v4->sin_port));
    } else {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof(ip));
        snprintf(buf, n, "[%s]:%d", ip, ntohs(v6->sin6_port));
    }
    return buf;
}

// "1.2.3.4:5000" or "[ipv6]:5000"
bool addr_parse(const char *text, struct sockaddr_storage *out, socklen_t *len)
{
    char host[128];
    snprintf(host, sizeof(host), "%s", text[0] == '[' ? text + 1 : text);

    char *colon = strrchr(host, ':');
    if (!colon)
        return false;
    *colon = '\0';
    if (colon > host && colon[-1] == ']')
        colon[-1] = '\0';

    struct addrinfo hints = {0}, *res;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, colon + 1, &hints, &res) != 0)
        return false;
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *len = res->ai_addrlen;
    freeaddrinfo(res);
    return true;
}

// tcp socket bound to our chat port. used for listen, connect and stun.
int net_socket(int family, uint16_t port)
{
    int on = 1, off = 0;
    int fd = socket(family, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));

    struct sockaddr_storage ss = {0};
    socklen_t len;
    if (family == AF_INET6) {
        // ipv6 socket that also takes ipv4
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&ss;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        len = sizeof(*v6);
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&ss;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        len = sizeof(*v4);
    }
    if (bind(fd, (struct sockaddr *)&ss, len) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// is another chat program already listening here? without this check
// SO_REUSEPORT would let 2 programs share the port
static bool port_taken(uint16_t port)
{
    int on = 1;
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 sa = {0};
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    bool taken = bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0;
    close(fd);
    return taken;
}

bool net_listen(app *a, uint16_t port)
{
    // second program on the same pc takes the next free port
    for (int i = 0; i < 20; i++, port++) {
        if (port_taken(port))
            continue;
        a->listen_fd = net_socket(AF_INET6, port);
        if (a->listen_fd >= 0 && listen(a->listen_fd, 8) == 0) {
            a->port = port;
            return true;
        }
    }
    return false;
}

static conn *conn_new(app *a)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        if (a->conns[i].state == C_FREE) {
            memset(&a->conns[i], 0, sizeof(conn));
            a->conns[i].fd = -1;
            return &a->conns[i];
        }
    }
    return NULL;
}

void net_close(conn *c)
{
    if (c->fd >= 0)
        close(c->fd);
    c->fd = -1;
    c->state = C_FREE;
    sodium_memzero(&c->sess, sizeof(c->sess));
}

static bool send_frame(conn *c, frame *f)
{
    uint8_t buf[FRAME_HDR + MAX_PAYLOAD];
    size_t n = frame_pack(f, buf);
    size_t sent = 0;

    while (sent < n) {
        ssize_t w = send(c->fd, buf + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0)
            return false;
        sent += w;
    }
    return true;
}

// tcp is up (we dialed or we accepted) -> send HELLO
static void connected(conn *c, app *a)
{
    frame f;
    size_t nlen = strlen(a->name);

    fcntl(c->fd, F_SETFL, 0);   // blocking again
    f.type = FRAME_HELLO;
    put32(f.payload, a->id);
    memcpy(f.payload + 4, a->keys.pk, KEY_BYTES);
    memcpy(f.payload + 4 + KEY_BYTES, a->name, nlen);
    f.len = 4 + KEY_BYTES + nlen;

    c->state = C_HELLO;
    if (!send_frame(c, &f))
        net_close(c);
}

void net_accept(app *a)
{
    struct sockaddr_storage sa;
    socklen_t len = sizeof(sa);
    int fd = accept(a->listen_fd, (struct sockaddr *)&sa, &len);
    if (fd < 0)
        return;

    conn *c = conn_new(a);
    if (!c) {
        close(fd);
        return;
    }

    // ipv4 arrives as ::ffff:1.2.3.4 on our ipv6 socket, turn it back into ipv4
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&sa;
    if (sa.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
        struct sockaddr_in v4 = {0};
        v4.sin_family = AF_INET;
        v4.sin_port = v6->sin6_port;
        memcpy(&v4.sin_addr, &v6->sin6_addr.s6_addr[12], 4);
        memset(&sa, 0, sizeof(sa));
        memcpy(&sa, &v4, sizeof(v4));
        len = sizeof(v4);
    }

    c->fd = fd;
    c->addr = sa;
    c->addrlen = len;
    c->outgoing = false;
    connected(c, a);
}

static void dial_try(conn *c, app *a)
{
    c->tried_at = now_ms();
    c->fd = net_socket(c->addr.ss_family, a->port);
    if (c->fd < 0)
        return;

    fcntl(c->fd, F_SETFL, O_NONBLOCK);   // don't freeze the program while connecting
    if (connect(c->fd, (struct sockaddr *)&c->addr, c->addrlen) == 0) {
        connected(c, a);
    } else if (errno != EINPROGRESS) {
        close(c->fd);
        c->fd = -1;
    }
}

bool net_dial(app *a, const struct sockaddr_storage *to, socklen_t len)
{
    conn *c = conn_new(a);
    if (!c)
        return false;
    c->state = C_DIALING;
    c->outgoing = true;
    c->addr = *to;
    c->addrlen = len;
    c->give_up_at = now_ms() + GIVE_UP_MS;
    dial_try(c, a);
    return true;
}

// poll says the connecting socket is ready, check if it worked
void net_dial_done(app *a, conn *c)
{
    int err = 0;
    socklen_t len = sizeof(err);
    getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len);
    if (err == 0) {
        connected(c, a);
    } else {
        close(c->fd);   // net_tick will try again
        c->fd = -1;
    }
}

void net_tick(app *a)
{
    char s[80];
    uint64_t now = now_ms();

    for (int i = 0; i < MAX_CONNS; i++) {
        conn *c = &a->conns[i];
        if (c->state != C_DIALING)
            continue;
        if (now > c->give_up_at) {
            say("-- could not connect to %s", addr_str(&c->addr, s, sizeof(s)));
            net_close(c);
        } else if (now - c->tried_at >= RETRY_MS) {
            if (c->fd >= 0)
                close(c->fd);
            dial_try(c, a);
        }
    }
}

static void got_hello(app *a, conn *c, frame *f)
{
    char s[80];

    if (f->len <= 4 + KEY_BYTES || f->len > 4 + KEY_BYTES + MAX_NAME) {
        net_close(c);
        return;
    }
    c->id = get32(f->payload);
    int nlen = f->len - 4 - KEY_BYTES;
    memcpy(c->name, f->payload + 4 + KEY_BYTES, nlen);
    c->name[nlen] = '\0';

    // if both sides dialed at once we have 2 connections to the same person.
    // keep the one dialed by the smaller id - both programs decide the same way.
    bool replaced = false;
    for (int i = 0; i < MAX_CONNS; i++) {
        conn *o = &a->conns[i];
        if (o == c || o->state != C_READY || o->id != c->id)
            continue;
        uint32_t c_dialer = c->outgoing ? a->id : c->id;
        uint32_t o_dialer = o->outgoing ? a->id : o->id;
        if (c_dialer < o_dialer) {
            net_close(o);
            replaced = true;
        } else {
            net_close(c);
            return;
        }
    }

    if (!sec_start(&c->sess, &a->keys, f->payload + 4)) {
        net_close(c);
        return;
    }
    c->state = C_READY;
    if (!replaced)
        say("-- connected to %s (%s)", c->name, addr_str(&c->addr, s, sizeof(s)));
}

static void got_text(conn *c, frame *f)
{
    uint8_t text[MAX_PAYLOAD + 1];
    int n = sec_open(&c->sess, f->payload, f->len, text);
    if (n < 0) {
        say("-- bad message from %s, disconnecting", c->name);
        net_close(c);
        return;
    }
    for (int i = 0; i < n; i++)
        if (text[i] < 32)
            text[i] = '?';   // no terminal control codes
    text[n] = '\0';
    say("%s: %s", c->name, text);
}

void net_read(app *a, conn *c)
{
    ssize_t r = recv(c->fd, c->in + c->inlen, sizeof(c->in) - c->inlen, 0);
    if (r <= 0) {
        if (c->state == C_READY)
            say("-- %s left", c->name);
        net_close(c);
        return;
    }
    c->inlen += r;

    // we might have half a frame, or several frames
    frame f;
    int used;
    while ((used = frame_unpack(c->in, c->inlen, &f)) > 0) {
        if (f.type == FRAME_HELLO && c->state == C_HELLO)
            got_hello(a, c, &f);
        else if (f.type == FRAME_TEXT && c->state == C_READY)
            got_text(c, &f);
        if (c->state == C_FREE)
            return;
        memmove(c->in, c->in + used, c->inlen - used);
        c->inlen -= used;
    }
    if (used < 0) {
        say("-- invalid data from %s, disconnecting", c->name);
        net_close(c);
    }
}

// send to everyone we are connected to
void net_send_text(app *a, const char *text)
{
    int count = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        conn *c = &a->conns[i];
        if (c->state != C_READY)
            continue;
        frame f;
        f.type = FRAME_TEXT;
        f.len = sec_seal(&c->sess, (const uint8_t *)text, strlen(text), f.payload);
        if (send_frame(c, &f)) {
            count++;
        } else {
            say("-- lost connection to %s", c->name);
            net_close(c);
        }
    }
    if (count == 0)
        say("-- not connected to anyone (try /peers)");
}
