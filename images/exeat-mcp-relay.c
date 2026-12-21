/* Bidirectional stdio <-> Unix-stream relay for MCP inside an exeat sandbox.
 *
 * Usage: exeat-mcp-relay [--socket PATH]
 * PATH defaults to $EXEAT_MCP_BRIDGE_SOCK, then /run/exeat/mcp-bridge.sock.
 *
 * The wire protocol is a raw byte pump (newline-delimited JSON-RPC / MCP
 * stdio framing). This program does not parse MCP.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char *socket_path(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "exeat-mcp-relay: --socket needs a path\n");
                exit(2);
            }
            return argv[i + 1];
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stderr,
                    "usage: exeat-mcp-relay [--socket PATH]\n"
                    "PATH defaults to $EXEAT_MCP_BRIDGE_SOCK, then "
                    "/run/exeat/mcp-bridge.sock\n");
            exit(0);
        }
        fprintf(stderr, "exeat-mcp-relay: unknown argument %s\n", argv[i]);
        exit(2);
    }
    const char *env = getenv("EXEAT_MCP_BRIDGE_SOCK");
    if (env && env[0] != '\0') {
        return env;
    }
    return "/run/exeat/mcp-bridge.sock";
}

static int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("exeat-mcp-relay: socket");
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "exeat-mcp-relay: socket path is too long\n");
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "exeat-mcp-relay: connect %s: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* Copy available bytes from `from` to `to`. Returns 0 on EOF of `from`,
 * 1 if more may remain, -1 on error. */
static int pump(int from, int to) {
    char buf[8192];
    for (;;) {
        ssize_t n = read(from, buf, sizeof(buf));
        if (n == 0) {
            return 0;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 1;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        char *p = buf;
        ssize_t left = n;
        while (left > 0) {
            ssize_t w = write(to, p, (size_t)left);
            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    struct pollfd out = {.fd = to, .events = POLLOUT};
                    if (poll(&out, 1, -1) < 0 && errno != EINTR) {
                        return -1;
                    }
                    continue;
                }
                return -1;
            }
            p += w;
            left -= w;
        }
    }
}

int main(int argc, char **argv) {
    const char *path = socket_path(argc, argv);
    int sock = connect_unix(path);
    if (sock < 0) {
        return 1;
    }
    if (set_nonblock(STDIN_FILENO) < 0 || set_nonblock(STDOUT_FILENO) < 0 ||
        set_nonblock(sock) < 0) {
        perror("exeat-mcp-relay: fcntl");
        close(sock);
        return 1;
    }

    int stdin_open = 1;
    int sock_open = 1;
    while (stdin_open || sock_open) {
        struct pollfd fds[2];
        int nfd = 0;
        int stdin_idx = -1;
        int sock_idx = -1;
        if (stdin_open) {
            stdin_idx = nfd;
            fds[nfd].fd = STDIN_FILENO;
            fds[nfd].events = POLLIN;
            fds[nfd].revents = 0;
            nfd++;
        }
        if (sock_open) {
            sock_idx = nfd;
            fds[nfd].fd = sock;
            fds[nfd].events = POLLIN;
            fds[nfd].revents = 0;
            nfd++;
        }
        int pr = poll(fds, (nfds_t)nfd, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("exeat-mcp-relay: poll");
            close(sock);
            return 1;
        }
        if (stdin_idx >= 0 && (fds[stdin_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            int r = pump(STDIN_FILENO, sock);
            if (r <= 0) {
                stdin_open = 0;
                shutdown(sock, SHUT_WR);
            }
        }
        if (sock_idx >= 0 && (fds[sock_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            int r = pump(sock, STDOUT_FILENO);
            if (r <= 0) {
                sock_open = 0;
            }
        }
    }
    close(sock);
    return 0;
}
