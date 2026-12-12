/*
 * FridgePad v1 - QuackSecure transport client for constrained POSIX boxes
 * (smart-fridge Linux, set-top boxes, any POSIX terminal).
 *
 * HONESTY / SCOPE (read this before "upgrading" it):
 *   FridgePad is a TRANSPORT client, not a crypto client. It moves opaque
 *   QuackSecure envelopes (spec/PROTOCOL.md) between the operator and the
 *   relay. It deliberately does NOT implement E2EE: end-to-end encryption is
 *   enforced by capable clients (native Rust/C core, desktop, mobile). The
 *   relay is a blind store-and-forward and sees ciphertext only.
 *
 *   Because it holds no keys and no ciphers, FridgePad can neither create
 *   nor decrypt chat content, and it never pretends to. What it does:
 *     - holds a 32-byte identity ("ik") at ~/.quack-fridge/identity (0600)
 *     - registers with the relay on start
 *     - sends raw envelopes you type as hex on the input line
 *     - polls the relay every 2 s and acks delivered sequence numbers
 *     - decodes envelope headers (ver/suite/typ/ik_s/ik_r/len) for display
 *       and shows payloads as hex, because APP/REKEY/ACK payloads are AEAD
 *       ciphertext that this client must not pretend to open
 *
 * Build:  make          (cc -std=c99 -Wall -Wextra -Werror)
 * Test:   make test     (runs ./fridgepad --demo, expects the line "DEMO OK")
 * Run:    ./fridgepad                 interactive (needs a TTY)
 *         ./fridgepad < cmds.txt      non-interactive line mode (no TTY)
 *         ./fridgepad --demo          headless deterministic simulated session
 *
 * Notes:
 *   - HTTP/1.1 only (no TLS): point it at a local relay or a TLS-terminating
 *     proxy. v1 fridge clients are meant for trusted-network/kiosk setups.
 *   - The JSON handling here is intentionally minimal (the relay API is
 *     small and fixed); it is not a general JSON parser.
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#include <ctype.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <termios.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <netdb.h>
#include <netinet/in.h>

#define BANNER "FridgePad v1 \xe2\x80\x94 transport client; E2EE enforced by capable clients; relay sees ciphertext only."

#define DEFAULT_SERVER "http://127.0.0.1:8080"
#define IDENT_DIR  ".quack-fridge"
#define IDENT_FILE "identity"
#define IDENT_LEN  32          /* ik is 32 bytes per PROTOCOL.md section 1 */
#define ENV_HDR    67          /* ver+suite+typ+ik_s+ik_r; len@67 BE32, payload@71. Spec prose says 81 but fields sum to 67; spec/vectors.json is the byte-exact contract (len@67 verified). */
#define MAX_ENV    (128 * 1024)
#define LOG_CAP    (256 * 1024)
#define INPUT_MAX  1024
#define HTTP_BUF   (512 * 1024)
#define POLL_MS    2000        /* relay poll cadence */
#define SELC_SLICE 250         /* select() slice for stdin, ms */

/* ------------------------------------------------------------------ */
/* global state                                                        */
/* ------------------------------------------------------------------ */

static char        g_server[256];           /* relay base URL           */
static uint8_t     g_ident[IDENT_LEN];      /* our ik                    */
static char        g_ident_hex[IDENT_LEN * 2 + 1];
static char        g_ident_path[640];
static char        g_peer_hex[65];          /* recipient ik, hex or ""   */
static long        g_ack_through = 0;       /* highest relay seq acked   */
static volatile sig_atomic_t g_quit = 0;
static char       *g_log;                   /* rolling log buffer        */
static size_t      g_log_len;
static size_t      g_log_printed;           /* bytes of g_log already shown */
static int         g_tty_raw = 0;
static struct termios g_old_tio;
static char        g_input[INPUT_MAX + 1];
static size_t      g_input_len;

/* big static work buffers (keep stack small for constrained boxes) */
static uint8_t g_env_buf[MAX_ENV];          /* envelope in/out           */
static char    g_b64_buf[(MAX_ENV * 4 / 3) + 8];
static char    g_json_buf[(MAX_ENV * 4 / 3) + 256];
static char    g_http_buf[HTTP_BUF];        /* raw HTTP response         */

/* ------------------------------------------------------------------ */
/* small utilities                                                      */
/* ------------------------------------------------------------------ */

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1;
}

static void log_reset(void)
{
    if (g_log == NULL)
        g_log = (char *)malloc(LOG_CAP);
    g_log_len = 0;
    g_log_printed = 0;
    if (g_log != NULL)
        g_log[0] = '\0';
}

static void log_vappendf(const char *fmt, va_list ap)
{
    char tmp[2048];
    int n;
    if (g_log == NULL)
        g_log = (char *)malloc(LOG_CAP);
    if (g_log == NULL)
        return;
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    if (n < 0)
        return;
    if (g_log_len + (size_t)n + 2 > LOG_CAP) {
        /* keep the tail: shift the buffer left */
        size_t keep = LOG_CAP / 2;
        memmove(g_log, g_log + (g_log_len - keep), keep);
        g_log_len = keep;
        if (g_log_printed > keep)
            g_log_printed = g_log_printed - keep;
        else
            g_log_printed = 0;
    }
    memcpy(g_log + g_log_len, tmp, (size_t)n);
    g_log_len += (size_t)n;   /* callers pass complete lines (fmt ends \n) */
}

static void log_appendf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_vappendf(fmt, ap);
    va_end(ap);
}

/* Print log lines appended since the last flush. */
static void log_flush_new(void)
{
    if (g_log != NULL && g_log_len > g_log_printed) {
        fwrite(g_log + g_log_printed, 1, g_log_len - g_log_printed, stdout);
        g_log_printed = g_log_len;
        fflush(stdout);
    }
}

static void hex_encode(const uint8_t *b, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i * 2]     = digits[(b[i] >> 4) & 0xF];
        out[i * 2 + 1] = digits[b[i] & 0xF];
    }
    out[n * 2] = '\0';
}

static int hex_digit(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decode hex; returns bytes written or -1 on invalid input. */
static long hex_decode(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s);
    size_t i;
    if (n % 2 != 0)
        return -1;
    if (n / 2 > cap)
        return -1;
    for (i = 0; i < n; i += 2) {
        int hi = hex_digit((unsigned char)s[i]);
        int lo = hex_digit((unsigned char)s[i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    return (long)(n / 2);
}

static const char B64_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void b64_encode(const uint8_t *in, size_t n, char *out)
{
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     (uint32_t)in[i + 2];
        out[o++] = B64_ALPHABET[(v >> 18) & 63];
        out[o++] = B64_ALPHABET[(v >> 12) & 63];
        out[o++] = B64_ALPHABET[(v >> 6) & 63];
        out[o++] = B64_ALPHABET[v & 63];
    }
    if (i < n) {
        uint32_t v = (uint32_t)in[i] << 16;
        int rem = (int)(n - i);
        if (rem == 2)
            v |= (uint32_t)in[i + 1] << 8;
        out[o++] = B64_ALPHABET[(v >> 18) & 63];
        out[o++] = B64_ALPHABET[(v >> 12) & 63];
        out[o++] = (rem == 2) ? B64_ALPHABET[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
}

/* Decode base64; returns bytes written or -1. Ignores whitespace. */
static long b64_decode(const char *s, uint8_t *out, size_t cap)
{
    uint32_t acc = 0;
    int accbits = 0;
    size_t o = 0;
    for (; *s != '\0'; s++) {
        int v;
        if (isspace((unsigned char)*s))
            continue;
        if (*s == '=')
            break;
        if (*s < 0 || strchr(B64_ALPHABET, *s) == NULL)
            return -1;
        v = (int)(strchr(B64_ALPHABET, *s) - B64_ALPHABET);
        acc = (acc << 6) | (uint32_t)v;
        accbits += 6;
        if (accbits >= 8) {
            accbits -= 8;
            if (o >= cap)
                return -1;
            out[o++] = (uint8_t)((acc >> accbits) & 0xFF);
        }
    }
    return (long)o;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* ------------------------------------------------------------------ */
/* envelope helpers (framing per PROTOCOL.md section 2)                */
/* ------------------------------------------------------------------ */

/* Validate an envelope: ver=0x01, suite in {1,2}, len field consistent.
 * We do NOT check crypto semantics; envelopes are opaque to a transport
 * client, so "valid" here only means "well-framed". */
static int env_validate(const uint8_t *b, size_t n)
{
    if (n < ENV_HDR + 4)
        return 0;
    if (b[0] != 0x01)
        return 0;
    if (b[1] != 0x01 && b[1] != 0x02)
        return 0;
    if (n > MAX_ENV)
        return 0;
    if ((size_t)be32(b + ENV_HDR) != n - (ENV_HDR + 4))
        return 0;
    return 1;
}

static const char *env_typ_name(uint8_t typ)
{
    switch (typ) {
    case 0x01: return "INIT";
    case 0x02: return "REKEY";
    case 0x03: return "APP";
    case 0x04: return "ACK";
    default:   return "???";
    }
}

/* Log one envelope with its decoded header. Payload is shown as hex only:
 * for APP/REKEY/ACK it is AEAD ciphertext that FridgePad cannot and must
 * not pretend to decrypt (see honesty note at top of file). */
static void env_log_line(const char *tag, long seq, const uint8_t *b, size_t n)
{
    char iks[65], ikr[65], payhex[129];
    size_t shown = (n > ENV_HDR + 4) ? n - (ENV_HDR + 4) : 0;
    if (shown > 32)
        shown = 32;
    hex_encode(b + 3, 32, iks);
    hex_encode(b + 35, 32, ikr);
    hex_encode(b + ENV_HDR + 4, shown, payhex);
    log_appendf("%s seq=%ld ver=%02x suite=%02x typ=%02x(%s) len=%u "
                "from=%.16s... to=%.16s... payload[%zu of %zu]=%s%s\n",
                tag, seq, b[0], b[1], b[2], env_typ_name(b[2]),
                (unsigned)be32(b + ENV_HDR), iks, ikr, shown,
                (size_t)be32(b + ENV_HDR), payhex,
                (n > ENV_HDR + 4 + 32) ? "..." : "");
}

/* ------------------------------------------------------------------ */
/* identity                                                             */
/* ------------------------------------------------------------------ */

static void print_fingerprint_grouped(const uint8_t *ident)
{
    char fp[17];
    hex_encode(ident, 8, fp);   /* fingerprint = first 16 hex chars */
    printf("  fingerprint: %.4s %.4s %.4s %.4s\n", fp, fp + 4, fp + 8, fp + 12);
}

static int identity_load_or_create(int demo_mode)
{
    const char *home;
    struct stat st;

    if (demo_mode) {
        /* deterministic demo identity: bytes 0x10,0x11,0x12,... */
        int i;
        for (i = 0; i < IDENT_LEN; i++)
            g_ident[i] = (uint8_t)(0x10 + i);
        hex_encode(g_ident, IDENT_LEN, g_ident_hex);
        snprintf(g_ident_path, sizeof(g_ident_path), "<demo: not persisted>");
        return 0;
    }

    home = getenv("HOME");
    if (home == NULL || home[0] == '\0')
        home = ".";

    {
        char dir[640];
        int dn = snprintf(dir, sizeof(dir), "%s/%s", home, IDENT_DIR);
        if (dn < 0 || (size_t)dn >= sizeof(dir)) {
            fprintf(stderr, "fridgepad: HOME path too long\n");
            return -1;
        }
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            fprintf(stderr, "fridgepad: cannot create %s: %s\n", dir, strerror(errno));
            return -1;
        }
        dn = snprintf(g_ident_path, sizeof(g_ident_path), "%s/%s", dir, IDENT_FILE);
        if (dn < 0 || (size_t)dn >= sizeof(g_ident_path)) {
            fprintf(stderr, "fridgepad: identity path too long\n");
            return -1;
        }
    }

    if (stat(g_ident_path, &st) == 0 && S_ISREG(st.st_mode) &&
        (size_t)st.st_size == IDENT_LEN) {
        int fd = open(g_ident_path, O_RDONLY);
        long n = 0;
        if (fd < 0) {
            fprintf(stderr, "fridgepad: cannot open %s: %s\n",
                    g_ident_path, strerror(errno));
            return -1;
        }
        while (n < IDENT_LEN) {
            long r = read(fd, g_ident + n, (size_t)(IDENT_LEN - n));
            if (r <= 0)
                break;
            n += r;
        }
        close(fd);
        if (n != IDENT_LEN) {
            fprintf(stderr, "fridgepad: %s has %ld bytes, expected %d; "
                    "refusing to use it\n", g_ident_path, n, IDENT_LEN);
            return -1;
        }
    } else {
        int fd = open("/dev/urandom", O_RDONLY);
        long n = 0;
        if (fd < 0) {
            fprintf(stderr, "fridgepad: cannot open /dev/urandom: %s\n",
                    strerror(errno));
            return -1;
        }
        while (n < IDENT_LEN) {
            long r = read(fd, g_ident + n, (size_t)(IDENT_LEN - n));
            if (r <= 0) {
                fprintf(stderr, "fridgepad: short read from /dev/urandom\n");
                close(fd);
                return -1;
            }
            n += r;
        }
        close(fd);
        fd = open(g_ident_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            fprintf(stderr, "fridgepad: cannot write %s: %s\n",
                    g_ident_path, strerror(errno));
            return -1;
        }
        if (write(fd, g_ident, IDENT_LEN) != IDENT_LEN) {
            fprintf(stderr, "fridgepad: short write to %s\n", g_ident_path);
            close(fd);
            return -1;
        }
        close(fd);
        chmod(g_ident_path, 0600);
        printf("[identity] generated new 32-byte ik -> %s (mode 0600)\n",
               g_ident_path);
    }
    hex_encode(g_ident, IDENT_LEN, g_ident_hex);
    return 0;
}

/* ------------------------------------------------------------------ */
/* minimal HTTP/1.1 client over POSIX sockets                          */
/* ------------------------------------------------------------------ */

typedef struct {
    char host[128];
    int  port;
} url_t;

/* Parse "http://host[:port]" (plain HTTP only; no TLS in v1). */
static int url_parse(const char *url, url_t *u)
{
    const char *p = url;
    const char *host_start;
    size_t n;

    if (strncmp(p, "http://", 7) != 0)
        return -1;
    p += 7;
    host_start = p;
    while (*p != '\0' && *p != '/' && *p != ':')
        p++;
    n = (size_t)(p - host_start);
    if (n == 0 || n >= sizeof(u->host))
        return -1;
    memcpy(u->host, host_start, n);
    u->host[n] = '\0';
    u->port = 80;
    if (*p == ':') {
        long port;
        char *end;
        p++;
        port = strtol(p, &end, 10);
        if (end == p || port <= 0 || port > 65535)
            return -1;
        u->port = (int)port;
    }
    return 0;
}

static int send_all(int fd, const char *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t r = send(fd, buf + off, n - off, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

/* Find "Content-Length:" case-insensitively in the header block. */
static long find_content_length(const char *hdr)
{
    static const char key[] = "content-length:";
    size_t i, klen = sizeof(key) - 1;
    for (i = 0; hdr[i] != '\0'; i++) {
        size_t j;
        int ok = 1;
        for (j = 0; j < klen; j++) {
            if (tolower((unsigned char)hdr[i + j]) != key[j]) {
                ok = 0;
                break;
            }
        }
        if (ok)
            return strtol(hdr + i + klen, NULL, 10);
    }
    return -1;
}

/*
 * One HTTP/1.1 request/response exchange.
 *   method: "GET" or "POST"; body may be NULL for GET.
 *   out receives the response body; *status_out the HTTP status code.
 * Returns 0 on success, -1 on transport/parse failure.
 * Timeouts: 6 s send/receive via SO_*TIMEO. Connect to an unreachable
 * host can still block per the OS default (noted v1 limitation).
 */
static int http_request(const char *method, const char *host, int port,
                        const char *path, const char *body,
                        char *out, size_t outcap, int *status_out)
{
    struct addrinfo hints, *res = NULL;
    char portstr[8];
    char hdr[512];
    int fd = -1, rc = -1;
    size_t total = 0;
    long content_len = -1;
    int headers_done = 0;
    size_t body_off = 0;
    struct timeval tv;

    *status_out = 0;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;          /* IPv4 only in v1 */
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || res == NULL) {
        log_appendf("[http] cannot resolve %s\n", host);
        return -1;
    }
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        log_appendf("[http] socket: %s\n", strerror(errno));
        freeaddrinfo(res);
        return -1;
    }
    tv.tv_sec = 6;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    if (connect(fd, res->ai_addr, (socklen_t)res->ai_addrlen) != 0) {
        log_appendf("[http] connect %s:%d: %s\n", host, port, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    snprintf(hdr, sizeof(hdr),
             "%s %s HTTP/1.1\r\nHost: %s:%d\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %lu\r\nConnection: close\r\n\r\n",
             method, path, host, port,
             (unsigned long)(body ? strlen(body) : 0));
    if (send_all(fd, hdr, strlen(hdr)) != 0) {
        log_appendf("[http] send header failed\n");
        goto done;
    }
    if (body != NULL && send_all(fd, body, strlen(body)) != 0) {
        log_appendf("[http] send body failed\n");
        goto done;
    }

    for (;;) {
        ssize_t r;
        if (total >= HTTP_BUF - 1)
            break;
        r = recv(fd, g_http_buf + total, HTTP_BUF - 1 - total, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            log_appendf("[http] recv: %s\n", strerror(errno));
            goto done;
        }
        if (r == 0)
            break;                       /* server closed (Connection: close) */
        total += (size_t)r;
        g_http_buf[total] = '\0';
        if (!headers_done) {
            char *hs = strstr(g_http_buf, "\r\n\r\n");
            if (hs != NULL) {
                headers_done = 1;
                body_off = (size_t)(hs - g_http_buf) + 4;
                content_len = find_content_length(g_http_buf);
                if (content_len >= 0 &&
                    (long)(total - body_off) >= content_len)
                    break;
            }
        } else if (content_len >= 0 &&
                   (long)(total - body_off) >= content_len) {
            break;
        }
    }
    if (!headers_done) {
        log_appendf("[http] malformed response (no header terminator)\n");
        goto done;
    }
    {
        char *sp = strchr(g_http_buf + 5, ' ');   /* skip "HTTP/" */
        if (sp == NULL) {
            log_appendf("[http] malformed status line\n");
            goto done;
        }
        *status_out = (int)strtol(sp + 1, NULL, 10);
    }
    {
        size_t blen = total - body_off;
        if (blen >= outcap)
            blen = outcap - 1;
        memmove(out, g_http_buf + body_off, blen); /* out may == g_http_buf */
        out[blen] = '\0';
    }
    rc = 0;

done:
    if (fd >= 0)
        close(fd);
    return rc;
}

/* Issue a request against the configured relay. */
static int relay_request(const char *method, const char *path,
                         const char *body, char *out, size_t outcap,
                         int *status_out)
{
    url_t u;
    if (url_parse(g_server, &u) != 0) {
        log_appendf("[http] bad server URL '%s' (want http://host[:port])\n",
                    g_server);
        return -1;
    }
    return http_request(method, u.host, u.port, path, body, out, outcap,
                        status_out);
}

/* ------------------------------------------------------------------ */
/* relay API (PROTOCOL.md section 7)                                    */
/* ------------------------------------------------------------------ */

static void relay_register(void)
{
    char resp[4096];
    int status = 0;
    snprintf(g_json_buf, sizeof(g_json_buf), "{\"ik\":\"%s\"}", g_ident_hex);
    if (relay_request("POST", "/api/v1/register", g_json_buf, resp,
                      sizeof(resp), &status) != 0) {
        log_appendf("[http] POST /api/v1/register failed (relay unreachable? "
                    "set one with /server) - continuing\n");
        return;
    }
    if (status == 200)
        log_appendf("[http] POST /api/v1/register -> 200 (ik %s)\n",
                    g_ident_hex);
    else
        log_appendf("[http] POST /api/v1/register -> %d\n", status);
}

/* Send one envelope; returns relay seq or -1. Envelope travels base64
 * in JSON per the spec; it stays opaque bytes end to end. */
static long relay_send(const uint8_t *env, size_t n)
{
    char resp[4096];
    const char *q;
    int status = 0;
    long seq = -1;

    b64_encode(env, n, g_b64_buf);
    snprintf(g_json_buf, sizeof(g_json_buf),
             "{\"to\":\"%s\",\"envelope\":\"%s\"}", g_peer_hex, g_b64_buf);
    if (relay_request("POST", "/api/v1/send", g_json_buf, resp,
                      sizeof(resp), &status) != 0)
        return -1;
    if (status != 200) {
        log_appendf("[http] POST /api/v1/send -> %d\n", status);
        return -1;
    }
    q = strstr(resp, "\"seq\"");
    if (q != NULL) {
        q = strchr(q, ':');
        if (q != NULL)
            seq = strtol(q + 1, NULL, 10);
    }
    return seq;
}

static void relay_ack(long through)
{
    char resp[1024];
    int status = 0;
    snprintf(g_json_buf, sizeof(g_json_buf),
             "{\"ik\":\"%s\",\"through\":%ld}", g_ident_hex, through);
    if (relay_request("POST", "/api/v1/ack", g_json_buf, resp,
                      sizeof(resp), &status) != 0) {
        log_appendf("[http] POST /api/v1/ack failed\n");
        return;
    }
    if (status == 200)
        log_appendf("[http] POST /api/v1/ack through=%ld -> 200\n", through);
    else
        log_appendf("[http] POST /api/v1/ack -> %d\n", status);
}

/* Minimal JSON helpers for the fixed relay response shapes. */
static long json_parse_long(const char *s, const char **end)
{
    long v = 0;
    int neg = 0;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    while (isdigit((unsigned char)*s)) {
        v = v * 10 + (*s - '0');
        s++;
    }
    if (end != NULL)
        *end = s;
    return neg ? -v : v;
}

/* Parse a quoted string at s (no escapes expected: hex/b64 payloads). */
static int json_parse_string(const char *s, char *out, size_t cap,
                             const char **end)
{
    size_t o = 0;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s != '"')
        return -1;
    s++;
    while (*s != '\0' && *s != '"') {
        if (*s == '\\' && s[1] != '\0') {
            s++;                    /* accept one level of escaping */
        }
        if (o + 1 >= cap)
            return -1;
        out[o++] = *s;
        s++;
    }
    if (*s != '"')
        return -1;
    out[o] = '\0';
    if (end != NULL)
        *end = s + 1;
    return 0;
}

/* Fetch queued envelopes after g_ack_through, log them, and ack. */
static void poll_cycle(void)
{
    char path[256];
    const char *p;
    long maxseq = g_ack_through;
    int items = 0;
    int status = 0;

    snprintf(path, sizeof(path), "/api/v1/poll?ik=%s&after=%ld",
             g_ident_hex, g_ack_through);
    if (relay_request("GET", path, NULL, g_http_buf, HTTP_BUF, &status) != 0)
        return;
    if (status != 200) {
        log_appendf("[http] GET /api/v1/poll -> %d\n", status);
        return;
    }
    /* relay_request wrote the body into g_http_buf (out == g_http_buf);
     * parse it in place. */
    {
        p = g_http_buf;
        while ((p = strstr(p, "\"seq\"")) != NULL) {
            const char *colon = strchr(p + 5, ':');
            const char *ev, *eend;
            long seq;
            long en;
            if (colon == NULL)
                break;
            seq = json_parse_long(colon + 1, NULL);
            ev = strstr(colon + 1, "\"envelope\"");
            if (ev == NULL)
                break;
            if (json_parse_string(ev + 11, g_b64_buf, sizeof(g_b64_buf),
                                  &eend) != 0)
                break;
            en = b64_decode(g_b64_buf, g_env_buf, MAX_ENV);
            if (en <= 0 || !env_validate(g_env_buf, (size_t)en)) {
                log_appendf("[rx] seq=%ld UNPARSEABLE envelope dropped (%ld "
                            "bytes b64-decoded)\n", seq, en);
            } else {
                env_log_line("[rx]", seq, g_env_buf, (size_t)en);
                if (seq > maxseq)
                    maxseq = seq;
                items++;
            }
            p = eend;
        }
    }
    if (items > 0) {
        log_appendf("[poll] %d envelope(s) fetched\n", items);
        if (maxseq > g_ack_through) {
            relay_ack(maxseq);
            g_ack_through = maxseq;
        }
    }
}

/* ------------------------------------------------------------------ */
/* user interface                                                       */
/* ------------------------------------------------------------------ */

static void show_prompt(void)
{
    fputs("> ", stdout);
    fflush(stdout);
}

static void show_prompt_with_input(void)
{
    fputs("\r> ", stdout);
    fputs(g_input, stdout);
    fflush(stdout);
}

static void do_command(char *line)
{
    char *arg = line;
    while (*arg == ' ' || *arg == '\t')
        arg++;

    if (strcmp(arg, "/quit") == 0 || strcmp(arg, "/q") == 0) {
        g_quit = 1;
    } else if (strcmp(arg, "/help") == 0 || strcmp(arg, "/h") == 0) {
        log_appendf("commands:\n");
        log_appendf("  /quit            exit\n");
        log_appendf("  /help            this help\n");
        log_appendf("  /keys            identity fingerprint, paths, peer, server\n");
        log_appendf("  /server <url>    set relay base URL (http://host[:port]), re-register\n");
        log_appendf("  /peer <hex64>    set recipient identity key (64 hex chars)\n");
        log_appendf("  /poll            fetch queued envelopes now\n");
        log_appendf("  <hex envelope>   send a raw v1 envelope given as hex\n");
        log_appendf("note: FridgePad moves opaque envelopes only; it cannot create\n");
        log_appendf("      or read chat content (no E2EE here, by design).\n");
    } else if (strcmp(arg, "/keys") == 0 || strcmp(arg, "/status") == 0) {
        char fp[17];
        hex_encode(g_ident, 8, fp);
        log_appendf("identity : %s\n", g_ident_hex);
        log_appendf("           fingerprint: %.4s %.4s %.4s %.4s\n",
                    fp, fp + 4, fp + 8, fp + 12);
        log_appendf("file     : %s\n", g_ident_path);
        log_appendf("server   : %s\n", g_server);
        log_appendf("peer     : %s\n",
                    g_peer_hex[0] ? g_peer_hex : "<none: /peer <hex64>>");
        log_appendf("acked    : %ld\n", g_ack_through);
    } else if (strncmp(arg, "/server", 7) == 0) {
        char *url = arg + 7;
        while (*url == ' ' || *url == '\t')
            url++;
        if (strncmp(url, "http://", 7) != 0) {
            log_appendf("[err] /server wants http://host[:port]\n");
        } else {
            snprintf(g_server, sizeof(g_server), "%s", url);
            log_appendf("[server] relay set to %s\n", g_server);
            relay_register();
        }
    } else if (strncmp(arg, "/peer", 5) == 0) {
        char *peer = arg + 5;
        while (*peer == ' ' || *peer == '\t')
            peer++;
        if (strlen(peer) == 64 && hex_decode(peer, g_env_buf, 32) == 32) {
            snprintf(g_peer_hex, sizeof(g_peer_hex), "%s", peer);
            log_appendf("[peer] recipient set to %.16s...\n", g_peer_hex);
        } else {
            log_appendf("[err] /peer wants exactly 64 hex chars (32-byte ik)\n");
        }
    } else if (strcmp(arg, "/poll") == 0) {
        poll_cycle();
    } else {
        log_appendf("[err] unknown command '%s' (try /help)\n", arg);
    }
}

static void process_line(char *line)
{
    size_t n = strlen(line);
    long en;
    long seq;

    while (n > 0 && (line[n - 1] == ' ' || line[n - 1] == '\t' ||
                     line[n - 1] == '\r' || line[n - 1] == '\n')) {
        line[--n] = '\0';
    }
    if (n == 0)
        return;
    if (line[0] == '/') {
        do_command(line);
        return;
    }
    /* Anything else on the input line must be a raw envelope in hex.
     * FridgePad does not wrap or unwrap plaintext: producing envelopes
     * is the job of capable E2EE clients (see honesty note at top). */
    en = hex_decode(line, g_env_buf, MAX_ENV);
    if (en <= 0) {
        log_appendf("[err] input is not valid hex; envelopes are sent as hex "
                    "(see /help)\n");
        return;
    }
    if (!env_validate(g_env_buf, (size_t)en)) {
        log_appendf("[err] not a well-framed v1 envelope "
                    "(ver/suite/len check failed)\n");
        return;
    }
    if (g_peer_hex[0] == '\0') {
        log_appendf("[err] no peer set: /peer <64-hex ik> first\n");
        return;
    }
    seq = relay_send(g_env_buf, (size_t)en);
    if (seq >= 0)
        log_appendf("[tx] envelope %ld bytes -> relay seq %ld\n", en, seq);
    else
        log_appendf("[tx] send failed (see [http] lines above)\n");
}

/* Handle raw bytes from the TTY. esc tracks a pending ESC (arrow keys). */
static void handle_stdin_bytes(const char *buf, size_t n, int *esc)
{
    size_t i;
    for (i = 0; i < n && !g_quit; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (*esc) {
            *esc = 0;
            if (c == '[' || c == ';' || c == '~' ||
                (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                (c >= 'a' && c <= 'z'))
                continue;               /* consume CSI/alt sequences */
        }
        if (c == 27) {
            *esc = 1;
            continue;
        }
        if (c == 3) {                   /* Ctrl-C */
            g_quit = 1;
            continue;
        }
        if (c == 4 && g_input_len == 0) { /* Ctrl-D on empty line */
            g_quit = 1;
            continue;
        }
        if (c == '\r' || c == '\n') {
            g_input[g_input_len] = '\0';
            fputs("\r\n", stdout);
            process_line(g_input);
            g_input_len = 0;
            if (!g_quit)
                show_prompt();
            continue;
        }
        if (c == 127 || c == 8) {       /* backspace */
            if (g_input_len > 0) {
                g_input_len--;
                fputs("\b \b", stdout);
                fflush(stdout);
            }
            continue;
        }
        if (c >= 32 && c < 127 && g_input_len < INPUT_MAX) {
            g_input[g_input_len++] = (char)c;
            fputc((int)c, stdout);
            fflush(stdout);
        }
    }
}

static int tty_setup_raw(void)
{
    struct termios raw;
    if (tcgetattr(STDIN_FILENO, &g_old_tio) != 0)
        return -1;
    raw = g_old_tio;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0)
        return -1;
    g_tty_raw = 1;
    return 0;
}

static void tty_restore(void)
{
    if (g_tty_raw) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_old_tio);
        g_tty_raw = 0;
    }
}

static void interactive(void)
{
    fd_set fds;
    struct timeval tv;
    int ticks = 0;
    int esc = 0;
    size_t printed_before;

    log_appendf("[ui] interactive mode; type /help for commands\n");
    log_flush_new();
    show_prompt();

    while (!g_quit) {
        int r;
        FD_ZERO(&fds);
        FD_SET(STDIN_FILENO, &fds);
        tv.tv_sec = 0;
        tv.tv_usec = (long)SELC_SLICE * 1000;
        r = select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r > 0 && FD_ISSET(STDIN_FILENO, &fds)) {
            char buf[256];
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0)
                handle_stdin_bytes(buf, (size_t)n, &esc);
            else if (n == 0)
                break;                  /* EOF */
        }
        if (++ticks * SELC_SLICE >= POLL_MS) {
            printed_before = g_log_printed;
            ticks = 0;
            poll_cycle();
            if (g_log_len > printed_before) {
                if (g_input_len > 0)
                    fputs("\r\n", stdout);
                log_flush_new();
                if (!g_quit && g_input_len > 0)
                    show_prompt_with_input();
                else if (!g_quit)
                    show_prompt();
            }
        }
    }
}

/* Non-interactive line mode: stdin is not a TTY, so we skip raw mode and
 * the background poll loop; each input line is a command or an envelope
 * to send. Use /poll to fetch queued envelopes between lines. */
static void non_interactive(void)
{
    char line[INPUT_MAX + 1];
    log_appendf("[ui] non-interactive line mode (stdin is not a TTY); "
                "/help for commands\n");
    log_flush_new();
    while (!g_quit && fgets(line, sizeof(line), stdin) != NULL) {
        process_line(line);
        log_flush_new();
    }
    log_appendf("[ui] stdin closed; bye\n");
    log_flush_new();
}

/* ------------------------------------------------------------------ */
/* demo mode: headless, deterministic, no network, no TTY               */
/* ------------------------------------------------------------------ */

static void demo_envelope(uint8_t *out, size_t cap, size_t *outn,
                          uint8_t typ, const uint8_t *iks,
                          const uint8_t *ikr,
                          const uint8_t *payload, size_t plen)
{
    if (cap < ENV_HDR + 4 + plen) {
        fprintf(stderr, "demo: envelope buffer too small\n");
        exit(1);
    }
    out[0] = 0x01;                 /* ver   */
    out[1] = 0x01;                 /* suite */
    out[2] = typ;
    memcpy(out + 3, iks, 32);
    memcpy(out + 35, ikr, 32);
    put_be32(out + ENV_HDR, (uint32_t)plen);
    memcpy(out + ENV_HDR + 4, payload, plen);
    *outn = ENV_HDR + 4 + plen;
}

/*
 * Fully scripted, deterministic session. "Fake" envelopes use fixed
 * patterned bytes and are clearly labeled as simulated; nothing here
 * touches the network, the TTY, or the filesystem.
 */
static int run_demo(void)
{
    static uint8_t env1[MAX_ENV], env2[MAX_ENV], env3[MAX_ENV];
    uint8_t pay1[16], pay2[24], peer[32];
    size_t n1, n2, n3;
    int i;

    log_reset();
    printf("%s\n", BANNER);
    printf("[demo] headless deterministic session: no network, no TTY, "
           "fake envelopes.\n");

    identity_load_or_create(1);      /* fixed demo identity, not persisted */
    printf("[identity] demo ik: %s\n", g_ident_hex);
    print_fingerprint_grouped(g_ident);

    printf("[http] POST /api/v1/register -> 200 {\"ok\":true}  (simulated)\n");

    for (i = 0; i < 16; i++)
        pay1[i] = (uint8_t)(0xC0 + i);
    for (i = 0; i < 32; i++)
        peer[i] = (uint8_t)(0x50 + i);
    for (i = 0; i < 24; i++)
        pay2[i] = (uint8_t)(0xD0 + i);

    /* we send one fake APP envelope to the demo peer */
    {
        char peer_hex[65];
        hex_encode(peer, 32, peer_hex);
        demo_envelope(env1, MAX_ENV, &n1, 0x03, g_ident, peer, pay1, 16);
        printf("[send] to=%s envelope %lu bytes (fake) -> relay seq 1  "
               "(simulated)\n", peer_hex, (unsigned long)n1);
    }

    /* fake poll: two envelopes arrive from the demo peer */
    printf("[poll] GET /api/v1/poll?ik=%s&after=0 -> 200, 2 items  "
           "(simulated)\n", g_ident_hex);
    demo_envelope(env2, MAX_ENV, &n2, 0x03, peer, g_ident, pay2, 24);
    demo_envelope(env3, MAX_ENV, &n3, 0x01, peer, g_ident, pay1, 16);
    env_log_line("[rx]", 2, env2, n2);
    env_log_line("[rx]", 3, env3, n3);
    log_flush_new();

    printf("[ack] POST /api/v1/ack {\"ik\":\"%s\",\"through\":3} -> "
           "200 {\"ok\":true}  (simulated)\n", g_ident_hex);
    printf("DEMO OK\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

static void usage(const char *prog)
{
    printf("usage: %s [--demo] [--server URL] [--help]\n", prog);
    printf("  --demo          headless deterministic simulated session\n");
    printf("  --server URL    relay base URL, http://host[:port]\n");
    printf("  (no args)       interactive TTY chat, or line mode if "
           "stdin is not a TTY\n");
}

int main(int argc, char **argv)
{
    int demo = 0, i;
    const char *server_arg = NULL;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--demo") == 0) {
            demo = 1;
        } else if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            server_arg = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "fridgepad: unknown argument '%s'\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    log_reset();
    snprintf(g_server, sizeof(g_server), "%s", DEFAULT_SERVER);
    if (server_arg != NULL) {
        if (strncmp(server_arg, "http://", 7) != 0) {
            fprintf(stderr, "fridgepad: --server wants http://host[:port]\n");
            return 2;
        }
        snprintf(g_server, sizeof(g_server), "%s", server_arg);
    }

    if (identity_load_or_create(demo) != 0)
        return 1;

    if (demo)
        return run_demo();

    printf("%s\n", BANNER);
    printf("[server] relay = %s (change with /server URL)\n", g_server);

    if (isatty(STDIN_FILENO)) {
        relay_register();
        log_flush_new();
        if (tty_setup_raw() != 0) {
            fprintf(stderr, "fridgepad: termios setup failed: %s\n",
                    strerror(errno));
            return 1;
        }
        interactive();
        tty_restore();
        log_appendf("[ui] bye\n");
        log_flush_new();
    } else {
        relay_register();
        log_flush_new();
        non_interactive();
    }
    return 0;
}
