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

#include "ipc.h"

int main(int argc, char **argv) {
    int err = 0;
    struct sockaddr_un server = {
        .sun_family = AF_UNIX,
        .sun_path = SERVER_SOCKET,
    };

    int sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        goto cleanup;
    }

    err = connect(sockfd, (struct sockaddr *)&server, sizeof(server));
    if (err < 0) {
        perror("connect");
        goto cleanup;
    }

    char buffer[BUFFER_SIZE];
    size_t size = 0;

    struct cli_args_t packet = {
        .filter_type = PID,
        .pid = getpid(),
        .keep_root = false,
        .tracing = true,
        .trace = {
            .duration = 0,
            .num_syms = 2,
            .syms = NULL,
            .output = "randomfile.json",
            .mode = SECCOMP,
            .to_reduce = false,
        },
    };

    packet.trace.syms = calloc(packet.trace.num_syms, sizeof(char *));

    char *s;
    size_t len;

    s = "hello";
    len = strlen(s);
    packet.trace.syms[0] = malloc(len + 1);
    strcpy(packet.trace.syms[0], s);

    s = "secon:123";
    len = strlen(s);
    packet.trace.syms[1] = malloc(len + 1);
    strcpy(packet.trace.syms[1], s);

    printf("PID:       %d\n", packet.pid);
    printf("Keep root: %d\n", packet.keep_root);
    printf("Duration:  %ld\n", packet.trace.duration);
    printf("Num syms:  %zu\n", packet.trace.num_syms);
    for (int i = 0; i < packet.trace.num_syms; i++) {
        printf("  %s\n", packet.trace.syms[i]);
    }
    printf("Output:    %s\n", packet.trace.output);
    char *p = encode_packet_task_args(buffer, &packet);
    size = p - buffer;

    ssize_t n = write(sockfd, buffer, size);
    if (n < 0) {
        perror("write");
        goto cleanup;
    }

cleanup:
    if (sockfd)
        close(sockfd);
    free(packet.trace.syms[0]);
    free(packet.trace.syms[1]);
    free(packet.trace.syms);
    return err;
}
