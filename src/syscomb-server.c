#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "ipc.h"
#include "pinning.h"
#include "probes.h"
#include "syscomb.skel.h"

static volatile int sockfd = 0;
static volatile sig_atomic_t stop = 0;
static bool verbose = false;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

int bpf_init(struct syscomb_bpf *skel) {
    int err;

    err = syscomb_bpf__load(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    err = syscomb_bpf__attach(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(err));
        goto cleanup;
    }

    // Attach program to error injection functions with proper cookie settings,
    // ensuring the right mapping between error injection function and syscall
    // number
    err = attach_kprobes(skel->progs.override_syscall_filter,
                         &skel->links.override_syscall_filter);
    if (err) {
        fprintf(stderr, "failed to attach program enforcing syscall filters\n");
        goto cleanup;
    }

    err = pin_links(skel);
    if (err) {
        fprintf(stderr, "failed to pin one of the links\n");
        goto cleanup;
    }

cleanup:
    return err;
}

static void server_int_handler(int signo) {
    // Close the socket to force accept to terminate, as it is blocking
    // Also, we may need to call shutdown because only calling close may not
    // work https://stackoverflow.com/questions/35754754/how-to-terminate-a-socket-accept-blocking
    shutdown(sockfd, SHUT_RD);
    close(sockfd);
    sockfd = 0;
    stop = 1;
}

int setup_folders() {
    int err = 0;
    struct stat st = { 0 };

    // We can assume /run exists on the system
    if (stat(SERVER_RUNTIME_FOLDER, &st) == -1)
        err = mkdir(SERVER_RUNTIME_FOLDER, 0700);

    chmod(SERVER_RUNTIME_FOLDER, 0755);

    return err;
}

int handle_client(int clientfd, struct ucred *cred) {
    int err = 0;

    enum packet_type type;
    struct task_t *task = NULL;

    while (true) {
        void *out;
        err = recv_packet(clientfd, &out, &type);
        if (err) {
            fprintf(stderr, "Error parsing packet from client\n");
            return err;
        }
        task = (struct task_t *)out;

        if (type == PCK_BYE)
            break;

        printf("--- PCK START ---\n");
        printf("Filter type: %d\n", task->filter_type);
        if (task->filter_type != TASK_FILTER_NONE && task->filter_type != TASK_FILTER_COMMAND)
            printf("ID:          %d\n", task->id);
        if (task->filter_type == TASK_FILTER_COMMAND)
            printf("Command:     %s\n",
                   task->command_and_args ? task->command_and_args[0] : NULL);
        printf("Keep root:   %d\n", task->keep_root);
        printf("Tracing:     %d\n", task->tracing);
        if (task->tracing) {
            printf("Mode:        %d\n", task->trace.mode);
            printf("Num syms:    %zu\n", task->trace.num_syms);
            for (int i = 0; i < task->trace.num_syms; i++) {
                printf("  %s\n", task->trace.syms[i]);
            }
            printf("Duration:    %ld\n", task->trace.duration);
            printf("To reduce:   %d\n", task->trace.to_reduce);
        } else {
            printf("Action:      %d\n", task->enforce.action);
            printf("Error code:  %d\n", task->enforce.error_code);
            print_policy(task->enforce.policy);
        }
        printf("--- PCK END ---\n");
    }

    // TODO: Use the requested task args to setup tracing/enforcement

    free_task(task);
    return err;
}

int main() {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct syscomb_bpf *skel = NULL;
    int err = 0;
    struct sockaddr_un server = {
        .sun_family = AF_UNIX,
        .sun_path = SERVER_SOCKET,
    };

    // TODO: Set server verbosity

    if (setup_folders()) {
        err = errno;
        perror("Could not create required runtime folder " SERVER_RUNTIME_FOLDER);
        goto full_cleanup;
    }

    // Clear eventual existing socket files
    // bind(2) fails if there is already a file, as the socket
    // would be considered "bound"
    unlink(SERVER_SOCKET);

    libbpf_set_print(libbpf_print_fn);

    skel = syscomb_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        goto full_cleanup;
    }

    // err = bpf_init(skel);
    // if (err) {
    //     fprintf(stderr, "failed to initialize BPF environment: %s\n", strerror(err));
    //     goto full_cleanup;
    // }

    if (signal(SIGINT, server_int_handler) == SIG_ERR) {
        err = errno;
        perror("failed to set signal handler");
        goto full_cleanup;
    }

    sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        err = errno;
        perror("Could not create socket");
        goto full_cleanup;
    }

    // Our socket needs to be world-writable, otherwise
    // only privileged clients would be able to communicate
    // with us.
    // Problem is, by default socket files are created only world-readable.
    // Consequently, by following https://stackoverflow.com/questions/11781134/change-linux-socket-file-permissions/74329441#74329441
    // we need to do a couple of tricks with fchmod/chmod

    fchmod(sockfd, 0600);
    err = bind(sockfd, (struct sockaddr *)&server, sizeof(server));
    if (err) {
        err = errno;
        perror("Could not bind the socket");
        goto full_cleanup;
    }
    chmod(SERVER_SOCKET, 0666);

    // Setup the socket and starts accepting connections.

    err = listen(sockfd, SOMAXCONN);
    if (err) {
        err = errno;
        perror("Could not listen on socket");
        goto full_cleanup;
    }

    printf("Syscomb server waiting for connections.\n");

    while (!stop) {
        // We don't need to save information about the client
        // through sockaddr_un, we can get the client's identity through
        // getsockopt and SO_PEERCRED
        int clientfd = accept(sockfd, NULL, NULL);
        if (stop)
            break;
        if (clientfd < 0) {
            err = errno;
            perror("Could not accept a connection from a client");
            goto full_cleanup;
        }

        struct ucred clientcred;
        socklen_t clientcred_len;

        err = getsockopt(clientfd, SOL_SOCKET, SO_PEERCRED, &clientcred, &clientcred_len);
        if (err < 0) {
            err = errno;
            perror("getsockopt");
            goto full_cleanup;
        }

        printf("Client connected: pid=%d uid=%u gid=%u\n", clientcred.pid, clientcred.uid, clientcred.gid);

        // Fork to handle the client
        pid_t pid = fork();
        if (pid < 0) {
            err = errno;
            perror("Failed to fork current process");
            goto full_cleanup;
        }

        if (pid == 0) {
            // Handle the connection as fit
            err = handle_client(clientfd, &clientcred);

            // We can close sockfd as the child doesn't need it
            // Do not remove the file though!
            goto sock_cleanup;
        } else {
            // The parent can close clientfd as it's needed only by the child
            close(clientfd);
        }
    }

    printf("Terminating\n");

full_cleanup:
    // TODO: Unpin links only if all enforcement processes have terminated
    unpin_links(skel);
    syscomb_bpf__destroy(skel);
    unlink(SERVER_SOCKET);
sock_cleanup:
    if (sockfd)
        close(sockfd);

    return err;
}
