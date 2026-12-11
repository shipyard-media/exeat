/* Byte pipe for the agent sandbox.
 *
 * Listens on TCP 3128 (proxy), TCP 3129 (sandbox control API), and UDP 53
 * inside an internal Docker network. TCP connections are copied to Unix
 * sockets that only this container can see. DNS queries are handed to the
 * host daemon on a third socket so the audit log stays there; if that socket
 * is down, the query is answered locally with TEST-NET 203.0.113.10 and is
 * never forwarded. This process has no secrets and no policy.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define PROXY_PORT 3128
#define CONTROL_PORT 3129
#define DNS_PORT 53
#define SOCK_PATH "/run/exeat/proxy.sock"
#define CONTROL_PATH "/run/exeat/control.sock"
#define DNS_PATH "/run/exeat/dns.sock"

/* Set by the daemon when Unix sockets cannot cross the file share. */
static char upstream_host[256];
static int upstream_port;
static char token[160];

static int tcp_mode(void) {
    return upstream_host[0] != 0 && token[0] != 0 && upstream_port > 0;
}

static void load_upstream(void) {
    const char *up = getenv("EXEAT_UPSTREAM");
    const char *tok = getenv("EXEAT_TOKEN");
    const char *colon;
    size_t host_len;
    if (up == NULL || tok == NULL) {
        return;
    }
    colon = strrchr(up, ':');
    if (colon == NULL || colon == up) {
        return;
    }
    host_len = (size_t)(colon - up);
    if (host_len >= sizeof(upstream_host)) {
        return;
    }
    memcpy(upstream_host, up, host_len);
    upstream_host[host_len] = 0;
    upstream_port = atoi(colon + 1);
    strncpy(token, tok, sizeof(token) - 1);
}

static int write_all(int fd, const char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int read_full(int fd, unsigned char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

static void disable_forwarding(void) {
    FILE *file = fopen("/proc/sys/net/ipv4/ip_forward", "w");
    if (file) {
        fputs("0\n", file);
        fclose(file);
    }
    file = fopen("/proc/sys/net/ipv6/conf/all/forwarding", "w");
    if (file) {
        fputs("0\n", file);
        fclose(file);
    }
    file = fopen("/proc/sys/net/ipv6/conf/all/disable_ipv6", "w");
    if (file) {
        fputs("1\n", file);
        fclose(file);
    }
}

static int listen_tcp(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in addr;
    if (fd < 0) {
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 64) < 0) {
        perror("tcp listen");
        close(fd);
        return -1;
    }
    return fd;
}

static int listen_udp(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr;
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(DNS_PORT);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("udp listen");
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix(const char *path);

static int connect_tcp(void) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *item;
    char port[8];
    int fd = -1;
    snprintf(port, sizeof(port), "%d", upstream_port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(upstream_host, port, &hints, &res) != 0) {
        return -1;
    }
    for (item = res; item != NULL; item = item->ai_next) {
        fd = socket(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, item->ai_addr, item->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int write_preamble(int fd, const char *role, const char *ip) {
    char line[320];
    int n;
    /* Unix mode has no session token. A dash keeps the field positions. */
    const char *tok = token[0] != 0 ? token : "-";
    if (ip != NULL && ip[0] != 0) {
        n = snprintf(line, sizeof(line), "EXEAT1 %s %s %s\n", tok, role, ip);
    } else {
        n = snprintf(line, sizeof(line), "EXEAT1 %s %s\n", tok, role);
    }
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return -1;
    }
    return write_all(fd, line, (size_t)n);
}

/* Unix path, or TCP plus a token line. `target` is a socket path or a role.
 * `ip` is the sandbox address, when getpeername could read it. DNS on a
 * Unix socket stays length-prefixed, so it does not get the preamble. */
static int open_daemon(const char *target, const char *ip) {
    int fd;
    if (!tcp_mode()) {
        fd = connect_unix(target);
        /* Only the proxy socket carries a source line. Control stays HTTP
         * and DNS stays length-prefixed. */
        if (fd >= 0 && strcmp(target, SOCK_PATH) == 0 && ip != NULL && ip[0] != 0 &&
            write_preamble(fd, "proxy", ip) < 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    fd = connect_tcp();
    if (fd < 0) {
        perror("connect daemon");
        return -1;
    }
    if (write_preamble(fd, target, ip) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr;
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void splice_loop(int left, int right) {
    char buf[8192];
    for (;;) {
        fd_set fds;
        int maxfd = left > right ? left : right;
        FD_ZERO(&fds);
        FD_SET(left, &fds);
        FD_SET(right, &fds);
        if (select(maxfd + 1, &fds, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (FD_ISSET(left, &fds)) {
            ssize_t n = read(left, buf, sizeof(buf));
            if (n <= 0 || write_all(right, buf, (size_t)n) < 0) {
                break;
            }
        }
        if (FD_ISSET(right, &fds)) {
            ssize_t n = read(right, buf, sizeof(buf));
            if (n <= 0 || write_all(left, buf, (size_t)n) < 0) {
                break;
            }
        }
    }
}

static void build_sink(const unsigned char *query, int n, unsigned char *out, int *out_len) {
    int end = 12;
    int i;
    if (n < 12) {
        *out_len = 0;
        return;
    }
    while (end < n) {
        int len = query[end];
        if (len == 0) {
            end += 1;
            break;
        }
        if ((len & 0xC0) == 0xC0) {
            end += 2;
            break;
        }
        end += 1 + len;
        if (end > n) {
            *out_len = 0;
            return;
        }
    }
    end += 4;
    if (end > n) {
        end = n;
    }
    if (end > 1500 - 16) {
        *out_len = 0;
        return;
    }
    memcpy(out, query, (size_t)end);
    out[2] = (unsigned char)(0x84 | (query[2] & 0x01));
    out[3] = 0x00;
    out[6] = 0;
    out[7] = 1;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    i = end;
    out[i++] = 0xC0;
    out[i++] = 0x0C;
    out[i++] = 0x00;
    out[i++] = 0x01;
    out[i++] = 0x00;
    out[i++] = 0x01;
    out[i++] = 0x00;
    out[i++] = 0x00;
    out[i++] = 0x00;
    out[i++] = 0x05;
    out[i++] = 0x00;
    out[i++] = 0x04;
    out[i++] = 203;
    out[i++] = 0;
    out[i++] = 113;
    out[i++] = 10;
    *out_len = i;
}

/* Ask the host daemon to answer and audit. Fall back to a local sink. */
static void handle_dns(int udp) {
    unsigned char query[1500];
    unsigned char out[1500];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n = recvfrom(udp, query, sizeof(query), 0, (struct sockaddr *)&peer, &peer_len);
    int out_len = 0;
    int fd;
    unsigned char lenb[2];
    if (n < 12) {
        return;
    }
    char ip[64];
    ip[0] = 0;
    if (inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip)) == NULL) {
        ip[0] = 0;
    }
    fd = open_daemon(tcp_mode() ? "dns" : DNS_PATH, ip[0] ? ip : NULL);
    if (fd >= 0) {
        lenb[0] = (unsigned char)((n >> 8) & 0xff);
        lenb[1] = (unsigned char)(n & 0xff);
        if (write_all(fd, (char *)lenb, 2) == 0 && write_all(fd, (char *)query, (size_t)n) == 0 &&
            read_full(fd, lenb, 2) == 0) {
            int rlen = (lenb[0] << 8) | lenb[1];
            if (rlen >= 12 && rlen <= (int)sizeof(out) && read_full(fd, out, (size_t)rlen) == 0) {
                out_len = rlen;
            }
        }
        close(fd);
    }
    if (out_len == 0) {
        fprintf(stderr, "dns relay unavailable, answering locally\n");
        build_sink(query, (int)n, out, &out_len);
    }
    if (out_len > 0) {
        sendto(udp, out, (size_t)out_len, 0, (struct sockaddr *)&peer, peer_len);
    }
}

static void handle_client(int client, const char *path) {
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    char ip[64];
    const char *source = NULL;
    ip[0] = 0;
    if (getpeername(client, (struct sockaddr *)&peer, &peer_len) == 0 &&
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip)) != NULL) {
        source = ip;
    }
    int upstream = open_daemon(path, source);
    if (upstream < 0) {
        perror(path);
        close(client);
        return;
    }
    splice_loop(client, upstream);
    close(client);
    close(upstream);
}

static void accept_tcp(int listen_fd, int other, int udp, const char *path) {
    int client = accept(listen_fd, NULL, NULL);
    pid_t pid;
    if (client < 0) {
        return;
    }
    pid = fork();
    if (pid == 0) {
        close(listen_fd);
        close(other);
        close(udp);
        handle_client(client, path);
        _exit(0);
    }
    close(client);
}

int main(void) {
    int proxy;
    int control;
    int udp;
    load_upstream();
    disable_forwarding();
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    proxy = listen_tcp(PROXY_PORT);
    control = listen_tcp(CONTROL_PORT);
    udp = listen_udp();
    if (proxy < 0 || control < 0 || udp < 0) {
        return 1;
    }
    fprintf(
        stderr,
        "exeat-forward listening tcp %d %d udp %d -> %s\n",
        PROXY_PORT,
        CONTROL_PORT,
        DNS_PORT,
        SOCK_PATH
    );
    for (;;) {
        fd_set fds;
        int maxfd = proxy;
        FD_ZERO(&fds);
        FD_SET(proxy, &fds);
        FD_SET(control, &fds);
        FD_SET(udp, &fds);
        if (control > maxfd) {
            maxfd = control;
        }
        if (udp > maxfd) {
            maxfd = udp;
        }
        if (select(maxfd + 1, &fds, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("select");
            return 1;
        }
        if (FD_ISSET(udp, &fds)) {
            handle_dns(udp);
        }
        if (FD_ISSET(proxy, &fds)) {
            accept_tcp(proxy, control, udp, tcp_mode() ? "proxy" : SOCK_PATH);
        }
        if (FD_ISSET(control, &fds)) {
            accept_tcp(control, proxy, udp, tcp_mode() ? "control" : CONTROL_PATH);
        }
    }
}
