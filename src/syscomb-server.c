#define _GNU_SOURCE

#include "ipc.h"
#include "pinning.h"
#include "probes.h"
#include "session.h"
#include "session_mgmt.h"
#include "server-cli.h"
#include "syscomb.skel.h"
#include "task.h"
#include "utils.h"
#include <bpf/libbpf.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile int sockfd = -1;
static volatile sig_atomic_t exit_server = false;
static bool verbose = false;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !verbose)
        return 0;
    return vfprintf(stderr, format, args);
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

/*
 * Open, load, attach, and pin BPF programs
 * Return the instance identifier if successful, negative error code otherwise
 */
int bpf_init(struct syscomb_bpf **skel, struct server_cli_args *args) {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    int err, instance;

    // Set libbpf print function
    libbpf_set_print(libbpf_print_fn);

    *skel = syscomb_bpf__open_opts(&open_opts);
    if (!(*skel)) {
        err = -errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        return err;
    }

    (*skel)->rodata->disable_existing_task = args->disable_existing_task;

    // We only load one of the two programs operating in the syscall critical
    // path to avoid the introduction of unmotivated overhead
    if (args->disable_error_injection) {
        // Here, we do not need to support disrupting actions needing error
        // injection support, so we can avoid loading the handle program and use
        // the more efficient monitor program instead
        err = bpf_program__set_autoload((*skel)->progs.handle_syscall_event,
                                        false);
        if (err) {
            fprintf(stderr, "failed to disable loading of BPF program: %s\n",
                    strerror(-err));
            return err;
        }
    } else {
        // Here, we want to support any kind of enforcement action, including the
        // ones needing error injection support. Hence, we disable loading of the
        // monitor program
        err = bpf_program__set_autoload((*skel)->progs.monitor_syscall_event,
                                        false);
        if (err) {
            fprintf(stderr, "failed to disable loading of BPF program: %s\n",
                    strerror(-err));
            return err;
        }
    }

    err = syscomb_bpf__load(*skel);
    if (err) {
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(-err));
        return err;
    }

    err = syscomb_bpf__attach(*skel);
    if (err) {
        fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(-err));
        return err;
    }

    if (!args->disable_error_injection) {
        // Attach program to error injection functions with proper cookie
        // settings, ensuring the right mapping between error injection function
        // and syscall number
        err = attach_kprobes((*skel)->progs.handle_syscall_event,
                             &(*skel)->links.handle_syscall_event);
        if (err) {
            fprintf(stderr, "failed to attach program enforcing syscall "
                    "filters\n");
            return err;
        }
    }

    instance = pin_links(*skel);
    if (instance < 0) {
        err = instance;
        fprintf(stderr, "failed to pin one of the links\n");
        return err;
    }

    return instance;
}

void *handle_signal(void *arg) {
    sigset_t *set = (sigset_t *)arg;
    int sig;

    sigwait(set, &sig);

    printf("Initiating shutdown...\n");
    exit_server = true;

    // Close the socket to force accept to terminate, as it is blocking
    // Also, we may need to call shutdown because calling close may not work
    // https://stackoverflow.com/questions/35754754/how-to-terminate-a-socket-accept-blocking
    shutdown(sockfd, SHUT_RD);
    close(sockfd);
    sockfd = -1;

    return NULL;
}

/*
 * Arguments of the handle_client function
 *
 * We package them in a struct to be compatible with pthread_create, which
 * expects a single void* argument
 */
struct handle_client_args {
    struct syscomb_bpf *skel;
    int instance;
    struct server_cli_args *server_args;
    uint32_t session_id;
    int sockfd;
    struct bpf_link **links;
};

void *handle_client(void *args) {
    int err = 0, nevents;
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    enum packet_type type;
    void *out = NULL;
    struct task_t *task = NULL;
    bool exit_client_request = false;
    struct session session;
    struct app_policy *policy = NULL;

    struct handle_client_args *hc_args = (struct handle_client_args *)args;
    struct syscomb_bpf *skel = hc_args->skel;
    int instance = hc_args->instance;
    struct server_cli_args *server_args = hc_args->server_args;
    uint32_t session_id = hc_args->session_id;
    int clientfd = hc_args->sockfd;
    struct bpf_link **links = hc_args->links;
    struct pollfd pfd = {
        .fd = clientfd,
        .events = POLLIN,
    };

    links = calloc(UPROBE_NUMBER, sizeof(*links));
    if (!links) {
        err = ENOMEM;
        goto cleanup;
    }

    // Retrieve client credentials
    err = getsockopt(clientfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len);
    if (err < 0) {
        err = errno;
        perror("getsockopt");
        goto cleanup;
    }

    printf("Client connected: pid=%d uid=%u gid=%u\n", cred.pid, cred.uid,
           cred.gid);

    // Wait for data to read on the socket with proper handling of signals up to
    // 5 seconds
    nevents = poll(&pfd, 1, SERVER_REQUEST_TIMEOUT);
    if (nevents < 0) {
        err = errno;
        perror("Error polling socket");
        goto cleanup;
    } else if (nevents == 0) {
        err = ETIMEDOUT;
        fprintf(stderr, "Timeout expired while waiting for client data\n");
        goto cleanup;
    } else if (nevents == 1 && !(pfd.revents & POLLIN)) {
        err = EINVAL;
        fprintf(stderr, "Unexpected poll event: %d\n", pfd.revents);
        goto cleanup;
    }

    err = recv_packet(clientfd, &out, &type);
    if (err) {
        err = errno;
        perror("Error parsing packet from client");
        goto cleanup;
    }

    if (type != PCK_TASK) {
        err = EINVAL;
        fprintf(stderr, "Unexpected packet type %d\n", type);
        goto cleanup;
    }

    task = (struct task_t *)out;
    out = NULL; // Prevent double free of out in cleanup

    printf("--- PCK START ---\n");
    print_task(task, true /* server side */);
    printf("--- PCK END ---\n");

    // Ensure the server supports the requested task
    if (!has_support(server_args, task)) {
        err = ENOTSUP;
        fprintf(stderr, "Server does not support the requested task\n");
        goto cleanup;
    }

    // Ensure the client has permissions to execute the requested task
    if (!has_permissions(&cred, task)) {
        err = EPERM;
        fprintf(stderr, "Client does not have permissions for the task\n");
        goto cleanup;
    }

    printf("Session %d: Initializing...\n", session_id);

    // Insert session information (i.e., tracing/enforcement mode, filter type,
    // filter id, etc.)
    err = add_session_info(skel->maps.session_map, session_id, task);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to insert session information: %s\n",
                strerror(err));
        goto revert_session;
    }

    // Setup current session states (i.e., syscall bitmaps and next states)
    err = add_session_states(skel->maps.state_map, session_id, task);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to insert session states\n");
        goto revert_session;
    }

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    // NOTE: This must go after inserting the session information and
    // initializing the session-dedicated state map, since both are used by the
    // uprobes
    err = attach_transition_uprobes(skel, -1 /* all pids */, session_id, links,
                                    task);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to attach state transition uprobes\n");
        goto remove_transition_uprobes;
    }

    // Handle filtering criteria
    // NOTE: This must go after finishing all the necessary preparation since it
    // activates the recognition of the session tracees
    err = add_filter_info(skel, session_id, links, task);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to insert filtering information\n");
        goto remove_transition_uprobes;
    }

    // Pin links to BPF filesystem
    err = pin_session_links(skel, instance, session_id, links);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to pin session links\n");
        goto remove_filter_info;
    }

    printf("Session %d: %s...\n", session_id,
           task->tracing ? "Tracing" : "Enforcement");

    // Confirm initialization of the session to the client
    err = send_packet(clientfd, NULL, PCK_ACK);
    if (err) {
        err = errno;
        perror("failed to send ack about the session initialization");
        goto finalize_session;
    }

    // Keep tracing/enforcement session active while the client has not
    // requested to terminate it, there are tracees, and we have not reached the
    // target duration
    while (!exit_client_request && !exit_server) {
        // Wait for data to read on the socket with proper handling of signals
        // up to 100 ms
        nevents = poll(&pfd, 1, SERVER_LOOP_TIMEOUT);
        if (nevents < 0) {
            err = errno;
            perror("Error polling socket");
            goto finalize_session;
        } else if (nevents == 1) {
            if (!(pfd.revents & POLLIN)) {
                err = EINVAL;
                fprintf(stderr, "Unexpected poll event: %d\n", pfd.revents);
                goto finalize_session;
            }

            err = recv_packet(clientfd, &out, &type);
            if (err) {
                err = errno;
                fprintf(stderr, "Error parsing packet from client\n");
                goto finalize_session;
            }

            if (type != PCK_BYE && type != PCK_TERM) {
                err = EINVAL;
                fprintf(stderr, "Unexpected packet type %d\n", type);
                goto finalize_session;
            }

            // Exit when the client disconnects or requests to terminate the
            // tracing/enforcement session
            exit_client_request = true;
        }

        if (task->filter_type == TASK_FILTER_NONE ||
            task->filter_type == TASK_FILTER_UID ||
            task->filter_type == TASK_FILTER_BINARY) {
            // Skip lookup of the tracee task count for the filtering types not
            // based on specific tasks
            continue;
        }

        // Lookup session state
        err = bpf_map__lookup_elem(skel->maps.session_map, &session_id,
                                   sizeof(session_id), &session,
                                   sizeof(session), 0);
        if (err) {
            err = -err;
            fprintf(stderr, "failed to lookup session information: %s\n",
                    strerror(err));
            goto finalize_session;
        }

        // Terminate tracing when we attached to the target task and all tracee
        // tasks are terminated
        if (session.is_attached && !session.tracee_task_count) {
            exit_client_request = true;
        }
    }

finalize_session:
    if (task->filter_type == TASK_FILTER_CHILD) {
        // Terminate child process
        // NOTE: We cannot move this after gathering the final policy, since
        // the child process may perform syscalls that affect the traced policy
        kill_and_wait_process(task->id);
    }

    printf("Session %d: Finalizing...\n", session_id);

    if (!err) {
        if (task->tracing) {
            // Export traced policy
            policy = get_session_policy(skel->maps.state_map, session_id, task);
            if (!policy) {
                err = errno;
                goto unpin_session_links;
            }

            // Send application policy to the client
            err = send_packet(clientfd, policy, PCK_POL);
            if (err) {
                err = errno;
                perror("failed to send tracing session termination");
            }
        } else {
            // Send termination of enforcement session to the client
            err = send_packet(clientfd, NULL, PCK_TERM);
            if (err) {
                err = errno;
                perror("failed to send enforcement session termination");
            }
        }
    }

unpin_session_links:
    unpin_session_links(links);
remove_filter_info:
    del_filter_info(skel, links, task);
remove_transition_uprobes:
    detach_transition_uprobes(links);
revert_session:
    del_session_info(skel->maps.session_map, session_id);
    // Here, we do not remove session states, since the array of maps only
    // allows to overwrite entries, not to delete them
cleanup:
    free_task(task);
    free_packet(out, type);
    free_policy(policy);
    free(links);

    if (err) {
        err = send_packet(clientfd, &err, PCK_ERR);
        if (err) {
            perror("failed to send error");
        }
    }

    close(clientfd); // close socket file descriptor

    printf("Session %d: Done.\n", session_id);

    return NULL;
}

/*
 * Information about the thread spawned by the server to handle client
 * connections
 */
struct thread_info {
    pthread_t id;                   // Thread identifier
    struct handle_client_args args; // Thread arguments
    int ret;                        // Thread creation return value
};

int main(int argc, char **argv) {
    struct server_cli_args args;
    int err = 0, instance, clientfd = -1;
    struct syscomb_bpf *skel = NULL;
    sigset_t mask;
    pthread_t thr_signal_handler;
    struct thread_info thrs[MAX_SESSIONS];
    bool is_session_available = true;
    uint32_t idx = 0;

    // Initialize CLI arguments
    memset(&args, 0, sizeof(args));

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = opt,
        .parser = parse,
        .doc = doc,
    };

    // Initialize thread info structures to ensure we can distinguish the ones
    // actually used
    for (uint32_t i = 0; i < MAX_SESSIONS; i++) {
        thrs[i].args.links = NULL;
        thrs[i].ret = -1;
    }

    // Parse syscomb-server arguments
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &args);
    if (err) {
        goto cleanup;
    }

    // Set global verbose variable
    verbose = args.verbose;

    if (setup_folders()) {
        err = errno;
        perror(
            "Could not create required runtime folder " SERVER_RUNTIME_FOLDER);
        goto cleanup;
    }

    if (access(SERVER_SOCKET, F_OK) == 0) {
        fprintf(stderr, SERVER_SOCKET " already exists. Is another syscomb "
                "server instance running?\n");
        err = EADDRINUSE;
        goto cleanup;
    }

    instance = bpf_init(&skel, &args);
    if (instance < 0) {
        err = -instance;
        fprintf(stderr, "failed to initialize BPF environment: %s\n",
                strerror(instance));
        goto cleanup;
    }

    printf("Initialize syscomb server (id=%d)\n", instance);

    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);

    // Block SIGINT and SIGTERM in the main thread and the threads handling
    // clients connections, so only the signal handler thread will receive it
    pthread_sigmask(SIG_BLOCK, &mask, NULL);

    // Setup a thread handling the graceful termination of the server
    err = pthread_create(&thr_signal_handler, NULL, handle_signal, &mask);
    if (err) {
        errno = err;
        perror("Failed to create signal handler thread");
        goto cleanup;
    }

    sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        err = errno;
        perror("Could not create socket");
        goto cleanup_signal_handler;
    }

    // Our socket needs to be world-writable, otherwise
    // only privileged clients would be able to communicate
    // with us.
    // Problem is, by default socket files are created only world-readable.
    // Consequently, by following
    // https://stackoverflow.com/questions/11781134/change-linux-socket-file-permissions/74329441#74329441
    // we need to do a couple of tricks with fchmod/chmod

    fchmod(sockfd, 0600);
    err = bind(sockfd, (struct sockaddr *)&SERVER_ADDR, sizeof(SERVER_ADDR));
    if (err) {
        err = errno;
        perror("Could not bind the socket");
        goto cleanup_signal_handler;
    }
    chmod(SERVER_SOCKET, 0666);

    // Setup the socket and starts accepting connections.

    err = listen(sockfd, SOMAXCONN);
    if (err) {
        err = errno;
        perror("Could not listen on socket");
        goto cleanup_binding;
    }

    printf("Waiting for connections...\n");

    while (!exit_server) {
        clientfd = accept(sockfd, NULL, NULL);
        if (exit_server) {
            printf("No longer accepting connections\n");
            break;
        }
        if (clientfd < 0) {
            err = errno;
            perror("Could not accept a connection from a client");
            goto cleanup_threads;
        }

        if (!is_session_available) {
            // Try to find an available session identifier. If there is none, we
            // reject the connection
            idx = retrieve_next_session_id(skel->maps.session_map, idx);
            if (idx == INVALID_SESSION_ID) {
                fprintf(stderr, "Maximum number of active sessions reached. "
                        "Rejecting new connection.\n");
                close(clientfd);
                continue;
            }

            // Reset session availability flag
            is_session_available = true;
        }

        if (thrs[idx].ret == 0) {
            // The current idx was already used by a previous thread, so we
            // first wait for it to avoid creating a zombie thread and then
            // reset its info structure
            pthread_join(thrs[idx].id, NULL);
            thrs[idx].args.links = NULL;
            thrs[idx].ret = -1;
        }

        thrs[idx].args = (struct handle_client_args){
            .skel = skel,
            .instance = instance,
            .server_args = &args,
            .session_id = idx,
            .sockfd = clientfd,
        };

        thrs[idx].ret = pthread_create(&thrs[idx].id, NULL, handle_client,
                                       &thrs[idx].args);
        if (thrs[idx].ret) {
            errno = thrs[idx].ret;
            perror("Failed to create thread to handle client");
            close(clientfd);
            goto cleanup_threads;
        }

        idx = retrieve_next_session_id(skel->maps.session_map, idx);
        if (idx == INVALID_SESSION_ID) {
            // Here, despite the saturation of the number of active sessions, we
            // want to keep the server running, so we mark that there is no
            // available session
            is_session_available = false;
        }
    }


cleanup_threads:
    // Notify all client handling threads to exit
    exit_server = true;

    // Wait for all threads to terminate
    for (uint32_t i = 0; i < MAX_SESSIONS; i++) {
        if (!thrs[i].ret) {
            pthread_join(thrs[i].id, NULL);
        }
    }
cleanup_binding:
    unlink(SERVER_SOCKET);
cleanup_signal_handler:
    // Notify signal handler thread to exit
    pthread_kill(thr_signal_handler, SIGTERM);
    // Wait for signal handler thread to terminate
    pthread_join(thr_signal_handler, NULL);
cleanup:
    close(sockfd);
    unpin_links(skel);
    syscomb_bpf__destroy(skel);

    printf("Shutdown.\n");

    return err;
}
