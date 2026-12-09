#ifndef CHAT_H
#define CHAT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sodium.h>

#define DEFAULT_PORT  47000   // tcp, chat
#define BEACON_PORT   47001   // udp, lan discovery
#define MAX_CONNS     16
#define MAX_FOUND     16
#define MAX_NAME      31
#define MAX_TEXT      1000

#define BEACON_MS     2000
#define RETRY_MS      2000    // new connect() attempt every 2s
#define GIVE_UP_MS    30000

/*
 * Frame (all numbers big endian):
 *   [magic 2][type 1][length 2][payload ...]
 * length = payload size, needed because tcp is just a stream of bytes.
 */
#define FRAME_MAGIC  0x4343
#define FRAME_HDR    5
#define MAX_PAYLOAD  2048

enum {
    FRAME_HELLO  = 1,   // id(4) pubkey(32) name
    FRAME_TEXT   = 2,   // encrypted text
    FRAME_BEACON = 3    // id(4) port(2) name, sent over udp
};

typedef struct {
    uint8_t  type;
    uint16_t len;
    uint8_t  payload[MAX_PAYLOAD];
} frame;

size_t frame_pack(const frame *f, uint8_t *out);
int frame_unpack(const uint8_t *buf, size_t avail, frame *f);

void put16(uint8_t *p, uint16_t v);
void put32(uint8_t *p, uint32_t v);
uint16_t get16(const uint8_t *p);
uint32_t get32(const uint8_t *p);

// crypto.c
#define KEY_BYTES 32
#define TAG_BYTES 16

typedef struct {
    uint8_t pk[KEY_BYTES];
    uint8_t sk[KEY_BYTES];
} keypair;

typedef struct {
    uint8_t  tx[KEY_BYTES];   // key for what we send
    uint8_t  rx[KEY_BYTES];   // key for what we receive
    uint64_t tx_count;
    uint64_t rx_count;
} session;

void sec_keys(keypair *k);
bool sec_start(session *s, const keypair *me, const uint8_t *peer_pk);
int sec_seal(session *s, const uint8_t *msg, size_t len, uint8_t *out);
int sec_open(session *s, const uint8_t *in, size_t len, uint8_t *out);

enum { C_FREE, C_DIALING, C_HELLO, C_READY };

typedef struct {
    int state;
    int fd;                 // -1 while waiting for next dial attempt
    bool outgoing;          // true if we dialed
    struct sockaddr_storage addr;
    socklen_t addrlen;
    uint64_t tried_at;
    uint64_t give_up_at;
    uint8_t in[FRAME_HDR + MAX_PAYLOAD];   // bytes received, not yet a full frame
    size_t inlen;
    uint32_t id;
    char name[MAX_NAME + 1];
    session sess;
} conn;

typedef struct {
    bool used;
    uint32_t id;
    char name[MAX_NAME + 1];
    struct sockaddr_in addr;
} found;

typedef struct {
    char name[MAX_NAME + 1];
    uint32_t id;            // random, so two "alice"s are still different
    uint16_t port;
    keypair keys;
    int listen_fd;
    int beacon_fd;
    int stun_fd;            // left open so the router keeps our port mapping
    bool have_public;
    struct sockaddr_storage public_addr;
    conn conns[MAX_CONNS];
    found found[MAX_FOUND];
    bool running;
} app;

// discover.c
int beacon_open(void);
void beacon_send(app *a);
void beacon_recv(app *a);

// stun.c
bool stun_lookup(app *a);

// net.c
int net_socket(int family, uint16_t port);
bool net_listen(app *a, uint16_t port);
void net_accept(app *a);
bool net_dial(app *a, const struct sockaddr_storage *to, socklen_t len);
void net_dial_done(app *a, conn *c);
void net_read(app *a, conn *c);
void net_send_text(app *a, const char *text);
void net_tick(app *a);
void net_close(conn *c);
bool addr_parse(const char *text, struct sockaddr_storage *out, socklen_t *len);
const char *addr_str(const struct sockaddr_storage *sa, char *buf, size_t n);

// main.c
uint64_t now_ms(void);
void say(const char *fmt, ...);

#endif
