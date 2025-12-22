#include <arpa/inet.h>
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
#include "policy.h"
#include "task.h"

int main(int argc, char **argv) {
    int err = 0;

    // Initialize CLI arguments
    struct task_t task;
    task_set_defaults(&task);

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &task);
    if (err) {
        goto cleanup;
    }

    if (!task.tracing) {
        printf("Policy file: %s\n", task.enforce.profiles_path);
        task.enforce.policy = import_policy(task.enforce.profiles_path);
        printf("policy imported\n");
        printf("%p\n", task.enforce.policy);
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

    char buffer[MAX_PACKET_SIZE];
    size_t size = 0;

    char *p = encode_task(buffer, &task);
    if (p == NULL) {
        perror("Failed to encode task");
        goto cleanup;
    }
    size = p - buffer;

    ssize_t n = write(sockfd, buffer, size);
    if (n < 0) {
        perror("write");
        goto cleanup;
    }

cleanup:
    if (sockfd)
        close(sockfd);
    free(task.enforce.policy);
    free(task.trace.syms);
    return err;
}
