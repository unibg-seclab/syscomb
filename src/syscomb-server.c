#define _GNU_SOURCE

#include "ipc.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static volatile int sockfd = 0;
static volatile sig_atomic_t stop = 0;

static void INThandler(int signo) {
    // Close the socket to force accept to terminate, as it is blocking
    // Also, we may need to call shutdown because only calling close may not
    // work https://stackoverflow.com/questions/35754754/how-to-terminate-a-socket-accept-blocking
    shutdown(sockfd, SHUT_RD);
    close(sockfd);
    sockfd = 0;
    stop = 1;
}

int handle_client(int clientfd, struct ucred *cred) {
    int err = 0;

    void *out;

    enum packet_type type;

    err = recv_packet(clientfd, &out, &type);
    if (err) {
        fprintf(stderr, "Error parsing packet from client\n");
        return err;
    }

    struct task_args_t *packet = (struct task_args_t *)out;

    printf("Filter type: %d\n", packet->filter_type);
    printf("ID:          %d\n", packet->id);
    printf("Command:     %s\n",
           packet->command_and_args ? packet->command_and_args[0] : NULL);
    printf("Keep root:   %d\n", packet->keep_root);
    printf("Tracing:     %d\n", packet->tracing);
    if (packet->tracing) {
        printf("Mode:        %d\n", packet->trace->mode);
        printf("Num syms:    %zu\n", packet->trace->num_syms);
        for (int i = 0; i < packet->trace->num_syms; i++) {
            printf("  %s\n", packet->trace->syms[i]);
        }
        printf("Duration:    %ld\n", packet->trace->duration);
        printf("To reduce:   %d\n", packet->trace->to_reduce);
    } else {
        printf("Action:      %d\n", packet->enforce->action);
        printf("Error code:  %d\n", packet->enforce->error_code);
        // print_policy(packet->enforce->profiles);
    }

    free_task_args(packet);
    return err;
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

int main() {
    int err = 0;
    struct sockaddr_un server = {
        .sun_family = AF_UNIX,
        .sun_path = SERVER_SOCKET,
    };

    if (setup_folders()) {
        err = errno;
        perror("Could not create required runtime folder " SERVER_RUNTIME_FOLDER);
        goto full_cleanup;
    }

    // Clear eventual existing socket files
    // bind(2) fails if there is already a file, as the socket
    // would be considered "bound"
    unlink(SERVER_SOCKET);

    if (signal(SIGINT, INThandler) == SIG_ERR) {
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
    unlink(SERVER_SOCKET);
sock_cleanup:
    if (sockfd)
        close(sockfd);

    return err;
}
