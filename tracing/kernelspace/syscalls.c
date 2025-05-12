/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscalls.h"
#include "syscalls.skel.h"

const char *argp_program_version = "syscalls 0.1";

static const char argp_program_doc[] =
    "Trace open family syscalls\n"
    "\n"
    "USAGE: syscalls [-h] [-v] [-d DURATION] [-p PID] [-t TID] [-u UID]\n"
    "                [COMMAND ...]\n"
    "\n"
    "EXAMPLES:\n"
    "    ./syscalls                         # trace all syscalls\n"
    "    ./syscalls -d 10                   # trace for 10 seconds only\n"
    "    ./syscalls -p 181                  # trace process 181\n"
    "    ./syscalls -s /path/to/bin:func    # generate policy for specific symbols\n"
    "    ./syscalls -t 123                  # trace thread 123\n"
    "    ./syscalls -u 1000                 # trace user 1000\n"
    "    ./syscalls -- ls -l                # trace current command\n"
    "";

static const struct argp_option opts[] = {
    { "duration", 'd', "DURATION", 0, "Duration to trace"},
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "sym", 's', "SYM", 0, "Symbol triggering state transition" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static const struct timespec sleep_duration = {
    .tv_sec = 0,
    .tv_nsec = 100 * 1000000
};

static char filtering_criteria = 0; // no filtering
static bool first_argument = false;
static volatile sig_atomic_t exiting = 0;

static struct env {
    pid_t pid;
    pid_t tid;
    uid_t uid;
    long duration;
    char **syms;
    size_t num_syms;
    bool verbose;
    int command_starting_idx;
} env = { .uid = INVALID_UID, .num_syms = 0 };

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
    long pid, uid, duration;

    switch (key) {
    case 'd':
        errno = 0;
        duration = strtol(arg, NULL, 10);
        if (errno || duration <= 0) {
            fprintf(stderr, "Invalid duration: %s\n", arg);
            argp_usage(state);
        }
        env.duration = duration;
        break;
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env.verbose = true;
        break;
    case 'p':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid process ID: %s\n", arg);
            argp_usage(state);
        }
        env.pid = pid;
        filtering_criteria = 'p';
        break;
    case 's':
        if (!strstr(arg, ":")) {
            fprintf(stderr, "Invalid format for symbol %s\n", arg);
            argp_usage(state);
        }

        // Support insertion of multiple symbols by implementing a dynamic
        // array of strings
        if (!env.num_syms) {
            env.syms = malloc(sizeof(char *));
        } else {
            env.syms = realloc(env.syms, sizeof(char *) * (env.num_syms + 1));
        }

        if (!env.syms) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }

        env.syms[env.num_syms] = arg;
        env.num_syms++;
        break;
    case 't':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid thread ID: %s\n", arg);
            argp_usage(state);
        }
        env.tid = pid;
        filtering_criteria = 't';
        break;
    case 'u':
        errno = 0;
        uid = strtol(arg, NULL, 10);
        if (errno || uid < 0 || uid >= INVALID_UID) {
            fprintf(stderr, "Invalid UID %s\n", arg);
            argp_usage(state);
        }
        env.uid = uid;
        filtering_criteria = 'u';
        break;
    case ARGP_KEY_ARG:
        if (!first_argument) {
            first_argument = true;
            env.command_starting_idx = state->next - 1;
            filtering_criteria = 'c';
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !env.verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

static void sig_int(int signo) {
    exiting = 1;
}

int attach_uprobes(struct syscalls_bpf* skel, pid_t pid, char **syms, size_t cnt) {
    int err = 0;
    char *paths[cnt];
    char *actual_syms[cnt];
    char **curr_syms;
    uint64_t *cookies;
    size_t curr_cnt;

    // Split binary paths and symbols
    for (int i = 0; i < cnt; i++) {
        // Resolve binary path to an absolute path
        // NOTE: Not strictly necessary, but avoids inefficiencies when
        // referencing the same binary with different paths
        paths[i] = realpath(strtok(syms[i], ":"), NULL);
        if (!paths[i]) {
            err = errno;
            fprintf(stderr, "Cannot resolve path %s: %s\n", syms[i],
                    strerror(err));
            goto cleanup;
        }
        actual_syms[i] = strtok(NULL, "");
    }

    for (int i = 0; i < cnt; i++) {
        // Use uprobe multi

        // NOTE: This is attachment mode speeds up loading of the programs and
        // uses only one file descriptor per binary, but is only available from
        // Kernel version v6.6

        if (!paths[i]) {
            // Skip if path is NULL
            continue;
        }

        // Initialize dynamic arrays
        curr_syms = malloc(sizeof(char *));
        cookies = malloc(sizeof(uint64_t));
        if (!curr_syms || !cookies) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }
        curr_syms[0] = actual_syms[i];
        cookies[0] = 0;
        curr_cnt = 1;

        // Retrieve symbols associated with the current binary path
        for (int j = i + 1; j < cnt; j++) {
            if (strcmp(paths[i], paths[j])) {
                // Skip if paths differ
                continue;
            }

            // Extend dynamic arrays
            curr_syms = realloc(curr_syms, sizeof(char *) * (curr_cnt + 1));
            cookies = realloc(cookies, sizeof(uint64_t) * (curr_cnt + 1));
            if (!curr_syms || !cookies) {
                fprintf(stderr, "Out-of-memory error during symbol allocation\n");
                return ENOMEM;
            }
            curr_syms[curr_cnt] = actual_syms[j];
            cookies[curr_cnt] = j;
            curr_cnt++;

            // Mark current path and symbol pair as to skip
            free(paths[j]);
            paths[j] = NULL;
        }

        LIBBPF_OPTS(bpf_uprobe_multi_opts, opts,
            .syms = (const char **)curr_syms,
            .cookies = (const long long unsigned int *)cookies,
            .cnt = curr_cnt,
        );

        skel->links.trigger_state_transition = bpf_program__attach_uprobe_multi(
            skel->progs.trigger_state_transition, pid, paths[i], NULL, &opts
        );

        // Free dynamic arrays
        free(curr_syms);
        free(cookies);

        if (!skel->links.trigger_state_transition) {
            err = errno;
            fprintf(stderr, "failed to attach uprobes to %s: %s\n", paths[i],
                    strerror(err));
            goto cleanup;
        }

        // TODO: Fallback to classic uprobe attachment if uprobe multi fails
        // with invalid argument (requires reverting changes to paths)

        // // Use standard uprobe
        // LIBBPF_OPTS(bpf_uprobe_opts, opts,
        //     .func_name = actual_syms[i],
        //     .bpf_cookie = i,
        //     .retprobe = false,
        // );

        // skel->links.trigger_state_transition = bpf_program__attach_uprobe_opts(
        //     skel->progs.trigger_state_transition, -1, paths[i],
        //     0 /* offset for function */, &opts
        // );
        // if (!skel->links.trigger_state_transition) {
        //     err = errno;
        //     fprintf(stderr, "failed to attach uprobe %s:%s: %s\n", paths[i],
        //             syms[i], strerror(err));
        //     return err;
        // }
    }

cleanup:
    // Free memory allocated by realpath
    for (int i = 0; i < cnt; i++) {
        free(paths[i]);
    }

    return err;
}

void __attribute__ ((noinline)) attach_tracer() {}

int init_syscalls(struct syscalls_bpf* skel) {
    uint8_t empty_bitmap[NOF_SYSCALLS];
    uint32_t state_id;
    int err;

    memset(empty_bitmap, 0, NOF_SYSCALLS);
    for (state_id = 0; state_id < env.num_syms + 1 /* root */; state_id++) {
        err = bpf_map__update_elem(skel->maps.syscalls_map, &state_id,
                                   sizeof(uint32_t), empty_bitmap, NOF_SYSCALLS,
                                   0);
        if (err) {
            fprintf(stderr, "failed to initialize syscalls map: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

int get_syscalls(struct syscalls_bpf* skel, uint32_t key, uint8_t* syscalls) {
    int err;

    err = bpf_map__lookup_elem(skel->maps.syscalls_map, &key, sizeof(uint32_t),
                               syscalls, NOF_SYSCALLS, 0);
    if (err) {
        fprintf(stderr, "failed to lookup element with key = %d: %s\n", key,
                strerror(-err));
        return -err;
    }
    
    return 0;
}

int main(int argc, char **argv) {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    static const struct argp argp = {
        .options = opts,
        .parser = parse_arg,
        .doc = argp_program_doc,
    };
    struct syscalls_bpf *skel;
    int err, i;
    uint8_t empty_bitmap[NOF_SYSCALLS];
    uint8_t *syscalls;
    time_t time_end;
    pid_t attach_uprobe_pid;
    uint32_t state_id;
    sem_t *sem;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        goto cleanup_syms;

    libbpf_set_print(libbpf_print_fn);

    skel = syscalls_bpf__open_opts(&open_opts);
    if (!skel) {
        fprintf(stderr, "failed to open BPF object\n");
        err = errno;
        goto cleanup_syms;
    }

    // Initialize filtering options
    // NOTE: Here, we convert user space terminology to kernel space terminology
    switch (filtering_criteria) {
    case 'p':
        skel->rodata->targ_tgid = env.pid;
        attach_uprobe_pid = env.pid;
        break;
    case 't':
        skel->rodata->targ_pid = env.tid;
        attach_uprobe_pid = env.tid;
        break;
    case 'u':
        skel->rodata->targ_uid = env.uid;
        attach_uprobe_pid = -1 /* all pids */;
        break;
    case 'c':
        skel->rodata->wait_comm_init = env.command_starting_idx != 0;
        // Here we do not know the pid of the child process, so we postpone the
        // identification of the pid after the fork
        break;
    default:
        attach_uprobe_pid = -1 /* all pids */;
        break;
    }

    // Initialize length of the array map storing syscalls information
    err = bpf_map__set_max_entries(skel->maps.syscalls_map,
                                   env.num_syms + 1 /* root */);
    if (err) {
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(-err));
        goto cleanup;
    }

    err = syscalls_bpf__load(skel);
    if (err) {
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(-err));
        goto cleanup;
    }

    // Initialize bitmap-like arrays encoding syscalls for all application
    // states
    err = init_syscalls(skel);
    if (err) {
        goto cleanup;
    }

    if (filtering_criteria != 'c') {
        // Attach state transition uprobes to the target process
        err = attach_uprobes(skel, attach_uprobe_pid, env.syms, env.num_syms);
        if (err) {
            fprintf(stderr, "failed to attach state transition uprobes\n");
            goto cleanup;
        }
    }

    err = syscalls_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "failed to attach BPF programs\n");
        goto cleanup;
    }

    printf("%s\n", "Tracing...");

    pid_t pid;
    if (filtering_criteria == 'c') {
        sem = mmap(NULL, sizeof(sem_t), PROT_READ | PROT_WRITE,
                   MAP_ANONYMOUS | MAP_SHARED, -1, 0);
        if (sem == MAP_FAILED) {
            err = errno;
            fprintf(stderr, "failed to allocate shared memory: %s\n",
                    strerror(errno));
            goto cleanup;
        }

        err = sem_init(sem, true, 0);
        if (err) {
            err = errno;
            fprintf(stderr, "failed to create semaphore: %s\n",
                    strerror(errno));
            goto cleanup;
        }

        pid = fork();
        if (pid == -1) {
            fprintf(stderr, "failed to fork current process\n");
            goto cleanup;
        }
        
        if (pid != 0) {
            // Parent process

            // NOTE: Attaching uprobes after spawning the child process may cause state
            // transitions to be lost, unless the child waits for the parent process to
            // attach the eBPF programs before the execution of the exec syscall

            // Attach state transition uprobes to the child process
            err = attach_uprobes(skel, pid, env.syms, env.num_syms);
            if (err) {
                fprintf(stderr, "failed to attach state transition uprobes\n");
                goto cleanup;
            }

            // Signal child process to continue its execution
            err = sem_post(sem);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to notify child process: %s\n",
                        strerror(errno));
                goto cleanup;
            }

        } else {
            // Child process

            // NOTE: Relying on the default eBPF object lifecycle does not work
            // here because the file descriptor returned has the close-on-exec
            // flag automatically enabled. So, the eBPF object will be unloaded
            // during the execution of the exec syscall
            //
            // See:
            // https://eunomia.dev/en/tutorials/28-detach/
            // https://docs.kernel.org/userspace-api/ebpf/syscall.html

            // Wait for the uprobe attachement
            do {
                err = sem_wait(sem);
                if (err) { // && errno != EINTR) {
                    err = errno;
                    fprintf(stderr, "failed to wait for parent notification: %s\n",
                            strerror(errno));
                    goto cleanup;
                }
            } while (errno == EINTR);

            err = sem_destroy(sem);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to destroy semaphore: %s\n",
                        strerror(errno));
                goto cleanup;
            }

            err = munmap(sem, sizeof(sem_t));
            if (err) {
                err = errno;
                fprintf(stderr, "failed to delete shared memory: %s\n",
                        strerror(errno));
                goto cleanup;
            }

            // Enable tracing
            attach_tracer();

            // Run command
            err = execvp(argv[env.command_starting_idx],
                         argv + env.command_starting_idx);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to execute command %s: %s\n",
                        argv[env.command_starting_idx], strerror(errno));
                goto cleanup;
            }
        }
    }

    // Parent process

    if (signal(SIGINT, sig_int) == SIG_ERR || (filtering_criteria == 'c' &&
            signal(SIGCHLD, sig_int) == SIG_ERR)) {
        err = errno;
        fprintf(stderr, "failed to set signal handler: %s\n",
                strerror(errno));
        goto cleanup;
    }

    if (env.duration) {
        time_end = time(NULL) + env.duration;
    }

    while (!exiting) {
        nanosleep(&sleep_duration, NULL);
        if (env.duration && time(NULL) > time_end) {
            goto output;
        }
    }

output:
    syscalls = malloc(NOF_SYSCALLS);
    for (state_id = 0; state_id < env.num_syms + 1 /* root */; state_id++) {
        err = get_syscalls(skel, state_id, syscalls);
        if (err) {
            goto cleanup;
        }

        // Print syscall numbers 
        printf("%d: ", state_id);
        for (i = 0; i < NOF_SYSCALLS; i++) {
            if (syscalls[i]) {
                printf("%d ", i);
            }
        }
        printf("\n");
    }
    fflush(stdout);
    free(syscalls);

cleanup:
    syscalls_bpf__destroy(skel);

cleanup_syms:
    free(env.syms);

    return err;
}
