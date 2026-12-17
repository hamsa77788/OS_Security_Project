#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <getopt.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"

#define MAX_LINE 1024
#define BUF_SIZE 512

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0)
        die("setsockopt");

    struct sockaddr_in a = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)port)
    };

    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1)
        die_msg("invalid address");

    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0)
        die("bind");

    if (listen(fd, 8) < 0)
        die("listen");

    return fd;
}

static int send_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;

    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);

        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }

        if (n == 0) return -1;
        sent += (size_t)n;
    }

    return 0;
}

static void handle_client(int cfd)
{
    char buf[BUF_SIZE];
    char line[MAX_LINE + 1];
    size_t len = 0;

    for (;;) {
        ssize_t n = read(cfd, buf, sizeof buf);

        if (n < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "read error: %s\n", strerror(errno));
            return;
        }

        if (n == 0) {
            if (len > 0)
                (void)send_all(cfd, line, len);
            return;
        }

        for (ssize_t i = 0; i < n; i++) {
            unsigned char ch = (unsigned char)buf[i];

            if (ch == '\n') {
                line[len] = '\n';

                if (send_all(cfd, line, len + 1) < 0)
                    return;

                len = 0;
                continue;
            }

            if (len >= MAX_LINE) {
                fprintf(stderr, "line over %d bytes; closing client\n",
                        MAX_LINE);
                return;
            }

            line[len++] = (char)toupper(ch);
        }
    }
}

static void serve(int lfd)
{
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);

        if (cfd < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "accept error: %s\n", strerror(errno));
            continue;
        }

        handle_client(cfd);
        close(cfd);
    }
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };

    static const struct option longopts[] = {
        { "probe", required_argument, 0, OPT_PROBE },
        { "no-seccomp", no_argument, 0, OPT_NOSEC },
        { "no-mac", no_argument, 0, OPT_NOMAC },
        { "no-privdrop", no_argument, 0, OPT_NOPD },
        { 0 }
    };

    int c;

    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':
            {
                char *end;
                long value = strtol(optarg, &end, 10);

                if (*optarg == '\0' || *end != '\0' ||
                    value < 1 || value > 65535) {
                    die_msg("port must be between 1 and 65535");
                }

                port = (int)value;
            }
            break;

        case OPT_PROBE:
            probe = optarg;
            break;

        case OPT_NOSEC:
            o.no_seccomp = true;
            break;

        case OPT_NOMAC:
            o.no_mac = true;
            break;

        case OPT_NOPD:
            o.no_privdrop = true;
            break;

        default:
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    int lfd = make_listener(port);
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        fflush(stderr);
        _exit((int)r);
    }

    fprintf(stderr, "confined_d listening on 127.0.0.1:%d\n", port);

    serve(lfd);

    close(lfd);
    return 0;
}
