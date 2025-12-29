#include <arpa/inet.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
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

static volatile sig_atomic_t exit_client = 0;

static void client_int_handler(int signo) {
    exit_client = 1;
}

int main(int argc, char **argv) {
    int err = 0;
    void *out = NULL;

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

    err = send_packet(sockfd, &task, PCK_TASK);
    if (err) {
        perror("send_packet");
        goto cleanup;
    }

    if (signal(SIGINT, client_int_handler) == SIG_ERR) {
        err = errno;
        perror("failed to set signal handler");
        goto cleanup;
    }

    enum packet_type type;
    bool is_task_ok = false;
    struct app_policy *policy = NULL;

    int nevents;
    struct pollfd pfd = { .fd = sockfd, .events = POLLIN, };

    // Handle server responses
    while (!exit_client) {
        // Wait for data to read on the socket with proper handling of signals
        nevents = poll(&pfd, 1, -1 /* infinite timeout */);
        if (nevents < 0) {
            if (errno != EINTR) {
                err = errno;
                perror("Error polling socket");
                goto cleanup;
            }

            // Interrupted by signal, so ask the server to terminate the
            // tracing/enforcement session
            err = send_packet(sockfd, NULL, PCK_TERM);
            if (err) {
                perror("Error sending session termination request");
            }
        } else if (nevents == 1 && !(pfd.revents & POLLIN)) {
            fprintf(stderr, "Unexpected poll event: %d\n", pfd.revents);
            err = EINVAL;
            goto cleanup;
        }

        err = recv_packet(sockfd, (void **)&out, &type);
        if (err) {
            perror("Error parsing packet from server");
            goto cleanup;
        }

        switch (type) {
        case PCK_ACK:
            if (is_task_ok) {
                fprintf(stderr, "Unexpected acknowledgement\n");
                err = EINVAL;
                goto cleanup;
            }

            printf("%s...\n", task.tracing ? "Tracing" : "Enforcement");
            is_task_ok = true;
            break;
        case PCK_BYE:
            printf("Connection closed by the server\n");
            exit_client = true;
            break;
        case PCK_ERR:
            fprintf(stderr, "Error processing the task request\n");
            exit_client = true;
            break;
        case PCK_POL:
            if (!task.tracing /* enforcement */ || !is_task_ok) {
                fprintf(stderr, "Unexpected termination of tracing task\n");
                err = EINVAL;
                goto cleanup;
            }

            policy = (struct app_policy *)out;
            print_policy(policy);
            if (task.trace.output) {
                export_policy(policy, task.trace.output);
            }
            // NOTE: We do not free the policy, since it is an alias of the out
            // pointer that will be freed later.
            printf("Tracing task: done\n");
            exit_client = true;
            break;
        case PCK_TERM:
            if (task.tracing || !is_task_ok) {
                fprintf(stderr, "Unexpected termination of enforcement task\n");
                err = EINVAL;
                goto cleanup;
            }

            printf("Enforcement task: done\n");
            exit_client = true;
            break;
        default:
            fprintf(stderr, "Unexpected packet type %d\n", type);
            err = EINVAL;
            goto cleanup;
            break;
        }
    }

cleanup:
    free(out);
    if (sockfd >= 0)
        close(sockfd);
    free(task.enforce.policy);
    free(task.trace.syms);
    return err;
}
