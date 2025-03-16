/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscalls.h"
#include "syscalls.skel.h"

const char *argp_program_version = "syscalls 0.1";

// TODO: Fix cli for enforcement

static const char argp_program_doc[] =
	"Trace open family syscalls\n"
	"\n"
	"USAGE: syscalls [-h] [-v] [-p PID] [-t TID] [-u UID]\n"
	"                [COMMAND ...]\n"
	"\n"
	"EXAMPLES:\n"
	"    ./syscalls            # trace all syscalls\n"
	"    ./syscalls -p 181     # only trace PID 181\n"
	"    ./syscalls -t 123     # only trace TID 123\n"
	"    ./syscalls -u 1000    # only trace UID 1000\n"
	"    ./syscalls -- ls -l   # only trace current command\n"
	"";

static const struct argp_option opts[] = {
	{ NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
	{ "pid", 'p', "PID", 0, "Process ID to trace" },
	{ "tid", 't', "TID", 0, "Thread ID to trace" },
	{ "uid", 'u', "UID", 0, "User ID to trace" },
	{ "verbose", 'v', NULL, 0, "Verbose debug output" },
	{},
};

static const struct timespec sleep_duration = {
	.tv_sec = 0,
	.tv_nsec = 100 * 1000000
};

static char filtering_criteria = 0;	// no filtering
static bool first_argument = false;
static volatile sig_atomic_t exiting = 0;

static struct env {
	pid_t pid;
	pid_t tid;
	uid_t uid;
	bool verbose;
	int command_starting_idx;
} env = { .uid = INVALID_UID };

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
	long pid, uid;

	switch (key) {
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
			fprintf(stderr, "Invalid PID: %s\n", arg);
			argp_usage(state);
		}
		env.pid = pid;
		filtering_criteria = 'p';
		break;
	case 't':
		errno = 0;
		pid = strtol(arg, NULL, 10);
		if (errno || pid <= 0) {
			fprintf(stderr, "Invalid TID: %s\n", arg);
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

void __attribute__ ((noinline)) attach_tracer() {}

int main(int argc, char **argv) {
	LIBBPF_OPTS(bpf_object_open_opts, open_opts);
	static const struct argp argp = {
		.options = opts,
		.parser = parse_arg,
		.doc = argp_program_doc,
	};
	struct syscalls_bpf *obj;
	int err = 0;
	uint32_t zero = 0;
	uint8_t allow_all_bitmap[NOF_SYSCALLS];

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	libbpf_set_print(libbpf_print_fn);

	obj = syscalls_bpf__open_opts(&open_opts);
	if (!obj) {
		fprintf(stderr, "failed to open BPF object\n");
		return 1;
	}

	/* initialize global data (filtering options) */
	switch (filtering_criteria) {
	case 'p':
		obj->rodata->targ_tgid = env.pid;
		break;
	case 't':
		obj->rodata->targ_pid = env.tid;
		break;
	case 'u':
		obj->rodata->targ_uid = env.uid;
		break;
	case 'c':
		obj->rodata->wait_comm_init = env.command_starting_idx != 0;
		break;
	}

	err = syscalls_bpf__load(obj);
	if (err) {
		fprintf(stderr, "failed to load BPF object: %d\n", err);
		goto cleanup;
	}

	// Initialize syscalls map with an allow all bitmap for key = 0
	memset(allow_all_bitmap, 1, NOF_SYSCALLS);
	err = bpf_map__update_elem(obj->maps.syscall_filters_map, &zero,
							   sizeof(uint32_t), allow_all_bitmap, NOF_SYSCALLS, BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to initialize syscalls map: %d\n", err);
		goto cleanup;
	}

	err = syscalls_bpf__attach(obj);
	if (err) {
		fprintf(stderr, "failed to attach BPF programs\n");
		goto cleanup;
	}

	// TODO: Manually attach function to multiple kprobes matching the pattern
	// sys_enter_* with bpf_program__attach_kprobe_multi_opts()
	// But I am afraid the above pattern only works for tracepoints D:
	// https://stackoverflow.com/questions/60983944/attaching-bpf-to-sys-enter-tracepoint-available-through-proc-kallsyms

	printf("%s\n", "Enforcement...");

	pid_t pid;
	if (filtering_criteria == 'c') {
		pid = fork();
		if (pid == -1) {
			fprintf(stderr, "failed to fork current process\n");
			goto cleanup;
		}
		
		if (pid == 0) {
			// Run command in the child process
			// TODO: Avoid uprobe by getting the current tid and setting it
			attach_tracer();
			err = execvp(argv[env.command_starting_idx],
				argv + env.command_starting_idx);
			if (err) {
				fprintf(stderr, "failed to execute command %s: %s\n",
					argv[env.command_starting_idx], strerror(errno));
				return 1;
			}
		}
	}

	// TODO: Make it simpler by waiting the child process termination

	// Parent process
	if (signal(SIGINT, sig_int) == SIG_ERR || (filtering_criteria == 'c' &&
			signal(SIGCHLD, sig_int) == SIG_ERR)) {
		fprintf(stderr, "failed to set signal handler: %s\n",
			strerror(errno));
		err = 1;
		goto cleanup;
	}

	while (!exiting) {
		nanosleep(&sleep_duration, NULL);
	}

cleanup:
	syscalls_bpf__destroy(obj);

	return err != 0;
}
