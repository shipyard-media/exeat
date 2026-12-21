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
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define BUF_CAP 65536

struct buf {
    unsigned char data[BUF_CAP];
    size_t len;
    size_t off;
};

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

static size_t buf_space(const struct buf *b) {
    return BUF_CAP - b->len;
}

static int buf_read(struct buf *b, int fd) {
    if (b->off > 0 && b->len > 0) {
        memmove(b->data, b->data + b->off, b->len);
        b->off = 0;
    } else if (b->len == 0) {
        b->off = 0;
    }
    if (buf_space(b) == 0) {
        return 1;
    }
    ssize_t n = read(fd, b->data + b->len, buf_space(b));
    if (n == 0) {
        return 0;
    }
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return 1;
        }
        return -1;
    }
    b->len += (size_t)n;
    return 1;
}

static int buf_write(struct buf *b, int fd) {
    while (b->len > 0) {
        ssize_t n = write(fd, b->data + b->off, b->len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                return 1;
            }
            return -1;
        }
        b->off += (size_t)n;
        b->len -= (size_t)n;
    }
    b->off = 0;
    return 1;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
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

    struct buf to_sock = {0};
    struct buf to_out = {0};
    int stdin_open = 1;
    int sock_read_open = 1;
    int sock_wr_shutdown = 0;
    int rc = 0;

    while (stdin_open || sock_read_open || to_sock.len > 0 || to_out.len > 0) {
        struct pollfd fds[4];
        int nfd = 0;
        int i_in = -1, i_out = -1, i_sock = -1;

        if (stdin_open && buf_space(&to_sock) > 0) {
            i_in = nfd;
            fds[nfd++] = (struct pollfd){.fd = STDIN_FILENO, .events = POLLIN};
        }
        if (to_out.len > 0) {
            i_out = nfd;
            fds[nfd++] = (struct pollfd){.fd = STDOUT_FILENO, .events = POLLOUT};
        }
        short sock_ev = 0;
        if (sock_read_open && buf_space(&to_out) > 0) {
            sock_ev |= POLLIN;
        }
        if (to_sock.len > 0) {
            sock_ev |= POLLOUT;
        }
        if (sock_ev) {
            i_sock = nfd;
            fds[nfd++] = (struct pollfd){.fd = sock, .events = sock_ev};
        }
        if (nfd == 0) {
            break;
        }
        int pr = poll(fds, (nfds_t)nfd, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("exeat-mcp-relay: poll");
            rc = 1;
            break;
        }
        for (int i = 0; i < nfd; i++) {
            if (fds[i].revents & POLLNVAL) {
                fprintf(stderr, "exeat-mcp-relay: invalid fd\n");
                rc = 1;
                goto done;
            }
        }
        if (i_in >= 0 && (fds[i_in].revents & (POLLIN | POLLHUP | POLLERR))) {
            int r = buf_read(&to_sock, STDIN_FILENO);
            if (r < 0) {
                rc = 1;
                break;
            }
            if (r == 0) {
                stdin_open = 0;
            }
        }
        if (i_sock >= 0 && (fds[i_sock].revents & POLLOUT) && to_sock.len > 0) {
            if (buf_write(&to_sock, sock) < 0) {
                rc = 1;
                break;
            }
        }
        if (!stdin_open && to_sock.len == 0 && !sock_wr_shutdown) {
            shutdown(sock, SHUT_WR);
            sock_wr_shutdown = 1;
        }
        if (i_sock >= 0 && (fds[i_sock].revents & (POLLIN | POLLHUP | POLLERR))) {
            int r = buf_read(&to_out, sock);
            if (r < 0) {
                rc = 1;
                break;
            }
            if (r == 0) {
                sock_read_open = 0;
            }
        }
        if (i_out >= 0 && (fds[i_out].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (buf_write(&to_out, STDOUT_FILENO) < 0) {
                rc = 1;
                break;
            }
        } else if (to_out.len > 0 && i_out < 0) {
            if (buf_write(&to_out, STDOUT_FILENO) < 0) {
                rc = 1;
                break;
            }
        }
        if (!sock_read_open && to_out.len == 0) {
            break;
        }
        if (i_sock >= 0 && (fds[i_sock].revents & POLLERR) &&
            !(fds[i_sock].revents & (POLLIN | POLLOUT | POLLHUP))) {
            rc = 1;
            break;
        }
    }

done:
    close(sock);
    return rc;
}
