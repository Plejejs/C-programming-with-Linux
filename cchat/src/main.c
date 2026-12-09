// cchat - peer to peer chat over tcp
//
// One thread. poll() waits on the keyboard, the listening socket, the
// beacon socket and every connection, and wakes up every 200ms for timers.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <ifaddrs.h>
#include <net/if.h>
#include "chat.h"

static app a;
static bool prompt_shown;
static volatile sig_atomic_t stop;

uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000;
}

// print a line above the "> " prompt
void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    printf("\r\033[K");   // clear the current line first
    vprintf(fmt, ap);
    printf("\n> ");
    fflush(stdout);
    va_end(ap);
    prompt_shown = true;
}

static void cmd_whoami(void)
{
    char s[80];
    struct ifaddrs *ifs, *it;

    say("you are %s, port %d. others can /connect to:", a.name, a.port);
    if (getifaddrs(&ifs) == 0) {
        for (it = ifs; it; it = it->ifa_next) {
            if (!it->ifa_addr || (it->ifa_flags & IFF_LOOPBACK))
                continue;
            if (!(it->ifa_flags & IFF_RUNNING))
                continue;   // not connected
            if (!strncmp(it->ifa_name, "docker", 6) || !strncmp(it->ifa_name, "br-", 3))
                continue;

            struct sockaddr_storage ss = {0};
            if (it->ifa_addr->sa_family == AF_INET) {
                memcpy(&ss, it->ifa_addr, sizeof(struct sockaddr_in));
                ((struct sockaddr_in *)&ss)->sin_port = htons(a.port);
                say("   %-24s same network", addr_str(&ss, s, sizeof(s)));
            } else if (it->ifa_addr->sa_family == AF_INET6) {
                struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&ss;
                memcpy(v6, it->ifa_addr, sizeof(*v6));
                if ((v6->sin6_addr.s6_addr[0] & 0xE0) != 0x20)
                    continue;   // only public ipv6 (2000::/3)
                v6->sin6_port = htons(a.port);
                say("   %-24s ipv6, any network", addr_str(&ss, s, sizeof(s)));
            }
        }
        freeifaddrs(ifs);
    }

    if (!a.have_public)
        stun_lookup(&a);
    if (a.have_public)
        say("   %-24s other networks (from STUN)", addr_str(&a.public_addr, s, sizeof(s)));
    else
        say("   could not get public address (STUN failed)");
}

static void cmd_peers(void)
{
    char s[80];

    for (int i = 0; i < MAX_FOUND; i++) {
        found *p = &a.found[i];
        if (p->used)
            say("   %-12s seen on network  %s", p->name,
                addr_str((struct sockaddr_storage *)&p->addr, s, sizeof(s)));
    }
    for (int i = 0; i < MAX_CONNS; i++) {
        conn *c = &a.conns[i];
        if (c->state == C_READY)
            say("   %-12s CONNECTED        %s", c->name, addr_str(&c->addr, s, sizeof(s)));
        else if (c->state == C_DIALING)
            say("   %-12s connecting...    %s", "", addr_str(&c->addr, s, sizeof(s)));
    }
}

static void cmd_connect(const char *arg)
{
    struct sockaddr_storage to;
    socklen_t len = 0;
    char s[80];

    // a name from /peers?
    for (int i = 0; i < MAX_FOUND; i++) {
        if (a.found[i].used && !strcmp(a.found[i].name, arg)) {
            memcpy(&to, &a.found[i].addr, sizeof(a.found[i].addr));
            len = sizeof(a.found[i].addr);
        }
    }
    // otherwise an address
    if (len == 0 && !addr_parse(arg, &to, &len)) {
        say("-- don't know '%s'", arg);
        return;
    }
    if (net_dial(&a, &to, len))
        say("-- connecting to %s ...", addr_str(&to, s, sizeof(s)));
}

static void handle_line(char *line)
{
    if (line[0] != '/')
        net_send_text(&a, line);
    else if (!strncmp(line, "/connect ", 9))
        cmd_connect(line + 9);
    else if (!strcmp(line, "/peers"))
        cmd_peers();
    else if (!strcmp(line, "/whoami"))
        cmd_whoami();
    else if (!strcmp(line, "/quit"))
        a.running = false;
    else
        say("commands: /peers, /connect <name or ip:port>, /whoami, /quit");
}

static void read_keyboard(void)
{
    char line[MAX_TEXT + 2];
    if (!fgets(line, sizeof(line), stdin)) {
        a.running = false;   // ctrl+d
        return;
    }
    line[strcspn(line, "\n")] = '\0';

    prompt_shown = false;
    if (line[0])
        handle_line(line);
    if (!prompt_shown) {
        printf("> ");
        fflush(stdout);
    }
}

static void on_signal(int sig)
{
    (void)sig;
    stop = 1;
}

int main(int argc, char **argv)
{
    int port = DEFAULT_PORT;
    const char *name = getenv("USER");

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc)
            port = atoi(argv[++i]);
        else
            name = argv[i];
    }
    if (sodium_init() < 0)
        return 1;

    snprintf(a.name, sizeof(a.name), "%s", name ? name : "anon");
    a.id = randombytes_random();
    a.stun_fd = -1;
    a.running = true;
    sec_keys(&a.keys);
    setvbuf(stdin, NULL, _IONBF, 0);   // so poll() and fgets() agree on what's left
    signal(SIGINT, on_signal);

    if (!net_listen(&a, port)) {
        perror("listen");
        return 1;
    }
    a.beacon_fd = beacon_open();
    if (a.beacon_fd < 0)
        printf("warning: no LAN discovery, udp port %d is busy\n", BEACON_PORT);
    stun_lookup(&a);

    printf("cchat: you are %s, tcp port %d. type /help for commands\n", a.name, a.port);
    say("-- looking for others on the network...");

    uint64_t next_beacon = 0;
    while (a.running && !stop) {
        struct pollfd pfd[3 + MAX_CONNS];
        conn *who[3 + MAX_CONNS];
        int n = 3;

        pfd[0] = (struct pollfd){ STDIN_FILENO, POLLIN, 0 };
        pfd[1] = (struct pollfd){ a.listen_fd, POLLIN, 0 };
        pfd[2] = (struct pollfd){ a.beacon_fd, POLLIN, 0 };
        for (int i = 0; i < MAX_CONNS; i++) {
            conn *c = &a.conns[i];
            if (c->state == C_FREE || c->fd < 0)
                continue;
            // while connecting we wait for "writable", after that for "readable"
            short ev = (c->state == C_DIALING) ? POLLOUT : POLLIN;
            pfd[n] = (struct pollfd){ c->fd, ev, 0 };
            who[n++] = c;
        }

        if (poll(pfd, n, 200) > 0) {
            if (pfd[0].revents)
                read_keyboard();
            if (pfd[1].revents & POLLIN)
                net_accept(&a);
            if (pfd[2].revents & POLLIN)
                beacon_recv(&a);
            for (int i = 3; i < n; i++) {
                conn *c = who[i];
                if (!pfd[i].revents || c->fd != pfd[i].fd)
                    continue;   // closed in the meantime
                if (c->state == C_DIALING)
                    net_dial_done(&a, c);
                else
                    net_read(&a, c);
            }
        }

        if (a.beacon_fd >= 0 && now_ms() >= next_beacon) {
            beacon_send(&a);
            next_beacon = now_ms() + BEACON_MS;
        }
        net_tick(&a);
    }

    for (int i = 0; i < MAX_CONNS; i++)
        if (a.conns[i].state != C_FREE)
            net_close(&a.conns[i]);
    printf("\nbye\n");
    return 0;
}
