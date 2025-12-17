#include <arpa/inet.h>
#include <errno.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "cli.h"
#include "ipc.h"

int main(int argc, char **argv) {
    int err = 0;

    // Initialize CLI arguments
    struct cli_args_t args = {
        .pid = -1,
        .tid = -1,
        .uid = INVALID_UID,
        .command_and_args = NULL,
        .filter_type = 0,
        .keep_root = false,
        .tracing = true,
        .verbose = false,
        .trace = {
            .duration = 0,
            .syms = NULL,
            .num_syms = 0,
            .output = NULL,
            .mode = SECCOMP,
            .to_reduce = false,
        },
        .enforce = {
            .profiles_path = NULL,
            .action = ERRNO,
            .error_code = EPERM,
        },
    };

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &args);
    if (err) {
        goto cleanup;
    }

    // Create communication socket
    int sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        goto cleanup;
    }

    const struct sockaddr_un addr = {
        .sun_family = AF_UNIX,
        .sun_path = SERVER_SOCKET,
    };

    // Connect to the server address
    err = connect(sockfd, (struct sockaddr *)&addr, sizeof(addr));
    if (err < 0) {
        perror("connect");
        goto cleanup;
    }

    char buffer[BUFFER_SIZE];
    size_t size = 0;

    char *p = encode_packet_task_args(buffer, &args);
    size = p - buffer;

    ssize_t n = write(sockfd, buffer, size);
    if (n < 0) {
        perror("write");
        goto cleanup;
    }

cleanup:
    if (sockfd)
        close(sockfd);
    if (args.trace.syms)
        free(args.trace.syms);
    return err;
}
