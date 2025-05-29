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
#include "states.h"
#include "syscalls.skel.h"
#include "uprobes.h"
#include "syscalls.h"

const char *argp_program_version = "syscalls 0.1";

static const char argp_program_doc[] =
    "Trace syscalls\n"
    "\n"
    "USAGE: syscalls [-h] [-v] [-r] [-m MODE] [-s SYM] [-d DURATION]\n"
    "                [-p PID] [-t TID] [-u UID] -- [COMMAND ...]\n"
    "\n"
    "EXAMPLES:\n"
    "    ./syscalls                                 # trace all syscalls\n"
    "    ./syscalls -s /path/to/bin:func[+offset]   # trace all syscalls and generate\n"
    "                                               # policy for symbols\n"
    "    ./syscalls -d 10                           # trace for 10 seconds only\n"
    "    ./syscalls -o /path/to/output.json         # write syscall filters to file\n"
    "    ./syscalls -p 181                          # trace process 181\n"
    "    ./syscalls -t 123                          # trace thread 123\n"
    "    ./syscalls -u 1000                         # trace user 1000\n"
    "    ./syscalls -- ls -l                        # trace current command\n"
    "";

static const struct argp_option opts[] = {
    { "duration", 'd', "DURATION", 0, "Duration to trace"},
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "mode", 'm', "MODE", 0, "Mode: seccomp (default), seccomp-with-flow, stacking" },
    { "output", 'o', "FILE", 0, "Write syscall filters and flows to file" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "reduce", 'r', NULL, 0, "Minimize the number of states" },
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
    char *output;
    enum mode mode;
    bool to_reduce;
    bool verbose;
    int command_starting_idx;
} env = { .uid = INVALID_UID };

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

        if (env.num_syms > MAX_STATES - 1 /* root */) {
            fprintf(stderr, "Too many symbols (max %d symbols)\n",
                    MAX_STATES - 1);
            return E2BIG;
        }

        break;
    case 'm':
        if (!strncmp(arg, "seccomp", sizeof("seccomp"))) {
            env.mode = SECCOMP;
        } else if (!strncmp(arg, "seccomp-with-flow",
                            sizeof("seccomp-with-flow"))) {
            env.mode = SECCOMP_WITH_FLOW;
        } else if (!strncmp(arg, "stacking", sizeof("stacking"))) {
            env.mode = STACKING;
        } else {
            fprintf(stderr, "Invalid mode %s\n", arg);
            argp_usage(state);
        }
        break;
    case 'o':
        env.output = arg;
        break;
    case 'r':
        env.to_reduce = true;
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

bool exists_offset(char **attachment_points, size_t cnt) {
    char *sym, *offset;

    for (int i = 0; i < cnt; i++) {
        sym = strchr(attachment_points[i], ':') + 1;
        offset = strchr(sym, '+');
        if (offset) {
            return true;
        }
    }

    return false;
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

void __attribute__ ((noinline)) attach_tracer() {}

int main(int argc, char **argv) {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    static const struct argp argp = {
        .options = opts,
        .parser = parse_arg,
        .doc = argp_program_doc,
    };
    struct syscalls_bpf *skel = NULL;
    int err;
    time_t time_end;
    pid_t attach_uprobe_pid;
    sem_t *sem;
    uint32_t nof_states;
    char *bin = NULL;
    struct app_policy *policy = NULL;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        goto cleanup;

    if (env.mode == STACKING && exists_offset(env.syms, env.num_syms)) {
        fprintf(stderr, "The use of offset in stacking mode is unsupported\n");
        goto cleanup;
    }

    libbpf_set_print(libbpf_print_fn);

    skel = syscalls_bpf__open_opts(&open_opts);
    if (!skel) {
        fprintf(stderr, "failed to open BPF object\n");
        err = errno;
        goto cleanup;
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

    // Initialize mode of operation
    skel->rodata->is_stacking = (env.mode == STACKING);

    // Set syscall map size equal to the number of application states
    nof_states = env.num_syms + 1 /* root */;
    err = bpf_map__set_max_entries(skel->maps.state_map, nof_states);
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
    err = init_states(skel->maps.state_map, nof_states);
    if (err) {
        goto cleanup;
    }

    if (filtering_criteria != 'c') {
        // Attach state transition uprobes to the target process
        err = attach_uprobes(skel, attach_uprobe_pid, env.syms, env.num_syms,
                             (env.mode == STACKING));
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

    printf("Tracing...\n");

    pid_t pid;
    if (filtering_criteria == 'c') {
        sem = mmap(NULL, sizeof(*sem), PROT_READ | PROT_WRITE,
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

            // NOTE: Attaching uprobes after spawning the child process may
            // cause state transitions to be lost, unless the child waits for
            // the parent process to attach the eBPF programs before the
            // execution of the exec syscall

            // Attach state transition uprobes to the child process
            err = attach_uprobes(skel, pid, env.syms, env.num_syms,
                                 (env.mode == STACKING));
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

            err = munmap(sem, sizeof(*sem));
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
    bin = (env.command_starting_idx ? argv[env.command_starting_idx] : NULL);
    policy = get_policy(bin, env.mode, env.syms, skel->maps.state_map,
                        nof_states, env.to_reduce);
    if (!policy) {
        goto cleanup;
    }

    print_policy(policy);
    if (env.output) {
        export_policy(policy, env.output);
    }

cleanup:
    free(env.syms);
    free_policy(policy);
    syscalls_bpf__destroy(skel);

    return err;
}
