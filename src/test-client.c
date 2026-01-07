#include "cli.h"
#include "ipc.h"
#include "policy.h"
#include "task.h"
#include "utils.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t exit_client = 0;

static void client_int_handler(int signo) {
    exit_client = 1;
}

int main(int argc, char **argv) {
    int err = 0;
    void *out = NULL;

    // Initialize CLI arguments
    struct task_t *task = make_task();
    task_set_defaults(task);

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, task);
    if (err) {
        goto cleanup;
    }

    // Complete task information (e.g., resolve command and symbol paths)
    err = complete_task_info(task);
    if (err) {
        fprintf(stderr, "failed to complete task information: %s\n", strerror(err));
        goto cleanup;
    }

    // Create communication socket
    int sockfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sockfd < 0) {
        perror("socket");
        goto cleanup;
    }

    // Connect to the server address
    err = connect(sockfd, (struct sockaddr *)&SERVER_ADDR, sizeof(SERVER_ADDR));
    if (err < 0) {
        perror("connect");
        goto cleanup;
    }

    pid_t pid = 0;
    if (task->filter_type == TASK_FILTER_COMMAND) {
        // Determine user and group ids for the command runner process
        uid_t uid = task->uid != INVALID_UID ? task->uid : get_original_uid();
        gid_t gid = task->gid != INVALID_GID ? task->gid : get_original_gid();

        // Spawn a child process, if necessary change its user permissions, and
        // wait for a notification from the parent to start the execution of the
        // command
        pid = setup_command_runner(task->command_and_args, uid, gid);
        if (pid < 0) {
            err = -pid;
            fprintf(stderr, "failed to setup command runner: %s\n",
                    strerror(err));
            goto cleanup;
        }

        // Set filtering id equal to process identifier of the child process
        task->id = pid;
    }

    // Send tracing/enforcement task to the server
    err = send_packet(sockfd, task, PCK_TASK);
    if (err) {
        perror("send_packet");
        goto cleanup;
    }

    if (signal(SIGINT, client_int_handler) == SIG_ERR) {
        err = errno;
        perror("failed to set signal handler");
        goto cleanup;
    }

    int nevents;
    struct pollfd pfd = {
        .fd = sockfd,
        .events = POLLIN,
    };
    int timeout = -1 /* infinite timeout */;
    enum packet_type type;
    bool is_task_ok = false;
    struct app_policy *policy = NULL;

    // Handle server responses
    while (!exit_client) {
        // Wait for data to read on the socket with proper handling of signals
        nevents = poll(&pfd, 1, timeout);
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
        } else if (nevents == 0) {
            // Tracing duration has expired, so ask the server to terminate
            // the tracing session
            err = send_packet(sockfd, NULL, PCK_TERM);
            if (err) {
                perror("Error sending session termination request");
            }

            // Reset timeout to infinite to wait for server response
            timeout = -1;
            continue;
        } else if (nevents == 1 && !(pfd.revents & POLLIN)) {
            fprintf(stderr, "Unexpected poll event: %d\n", pfd.revents);
            err = EINVAL;
            goto cleanup;
        }

        err = recv_packet(sockfd, &out, &type);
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

            printf("%s...\n", task->tracing ? "Tracing" : "Enforcement");
            is_task_ok = true;

            if (task->filter_type == TASK_FILTER_COMMAND) {
                // Notify child process to proceed with the execution of the
                // command
                err = kill(pid, SIGUSR1);
                if (err) {
                    err = errno;
                    fprintf(stderr,
                            "failed to notify command runner process: %s\n",
                            strerror(err));
                    goto cleanup;
                }
            }

            if (task->tracing && task->trace.duration) {
                // Set timeout matching the tracing duration
                // NOTE: This only works since any packet coming from the server
                // after the 1st acknowledgement leads to the termination of the
                // tracing session
                timeout = 1000 * task->trace.duration; // milliseconds
            }

            break;
        case PCK_BYE:
            printf("Connection closed by the server\n");
            exit_client = true;
            break;
        case PCK_ERR:
            err = *(uint32_t *)out;
            fprintf(stderr, "Error response by the server (%d: %s)\n", err,
                    strerror(err));
            exit_client = true;
            break;
        case PCK_POL:
            if (!task->tracing /* enforcement */ || !is_task_ok) {
                fprintf(stderr, "Unexpected termination of tracing task\n");
                err = EINVAL;
                goto cleanup;
            }

            policy = (struct app_policy *)out;
            postprocess_policy(task, policy);
            print_policy(policy);
            if (task->trace.output) {
                export_policy(policy, task->trace.output);
            }
            // NOTE: We do not free the policy, since it is an alias of the out
            // pointer that will be freed later.
            printf("Tracing task: done\n");
            exit_client = true;
            break;
        case PCK_TERM:
            if (task->tracing || !is_task_ok) {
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

        free_packet(out, type);
        out = NULL; // Prevent double free when exiting the loop
    }

cleanup:
    if (task->filter_type == TASK_FILTER_COMMAND && pid > 0) {
        // Terminate child process
        kill_and_wait_child_process(pid);
    }

    free_packet(out, type);
    close(sockfd);
    free_task(task);
    return err;
}
