/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
	"    ./syscalls            # trace all syscalls\n"
	"    ./syscalls -d 10      # trace for 10 seconds only\n"
	"    ./syscalls -p 181     # only trace PID 181\n"
	"    ./syscalls -t 123     # only trace TID 123\n"
	"    ./syscalls -u 1000    # only trace UID 1000\n"
	"    ./syscalls -- ls -l   # only trace current command\n"
	"";

static const struct argp_option opts[] = {
	{ "duration", 'd', "DURATION", 0, "Duration to trace"},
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
	long duration;
	bool verbose;
	int command_starting_idx;
} env = { .uid = INVALID_UID };

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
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
			   va_list args)
{
	if (level == LIBBPF_DEBUG && !env.verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sig_int(int signo)
{
	exiting = 1;
}

void __attribute__ ((noinline)) attach_tracer() {}

int get_syscalls(struct syscalls_bpf* obj, uint8_t* syscalls) {
	uint64_t key;
	uint64_t *prev_key = NULL;
	int err, i;
	char curr_syscalls[NOF_SYSCALLS];

	syscalls = memset(syscalls, 0, NOF_SYSCALLS);
	while (true) {
		err = bpf_map__get_next_key(obj->maps.tracee_syscalls_map, prev_key,
									&key, sizeof(uint64_t));
		if (err == -ENOENT) {
			break;
		} else if (err) {
			fprintf(stderr, "failed to read syscalls: %d\n", err);
		}

		err = bpf_map__lookup_elem(obj->maps.tracee_syscalls_map, &key,
							       sizeof(uint64_t), &curr_syscalls,
								   NOF_SYSCALLS, 0);
		if (err) {
			fprintf(stderr, "failed to lookup element with key = %ld: %d\n",
				key, err);
		}
		
		for (i = 0; i < NOF_SYSCALLS; i++) {
			syscalls[i] |= curr_syscalls[i];
		}

		prev_key = &key;
	}
	
	return 0;
}

int main(int argc, char **argv)
{
	LIBBPF_OPTS(bpf_object_open_opts, open_opts);
	static const struct argp argp = {
		.options = opts,
		.parser = parse_arg,
		.doc = argp_program_doc,
	};
	struct syscalls_bpf *obj;
	int err, zero = 0;
	uint8_t empty_bitmap[NOF_SYSCALLS];
	uint8_t *syscalls;
	time_t time_end;

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	// TODO: Handle explicity that specifying tgid, pid, uid and command are
	// exclusive choices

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

	// Initialize syscalls map with an empty bitmap for key = 0
	memset(empty_bitmap, 0, NOF_SYSCALLS);
	err = bpf_map__update_elem(obj->maps.tracee_syscalls_map, &zero,
		sizeof(uint64_t), empty_bitmap, NOF_SYSCALLS, BPF_NOEXIST);
	if (err) {
		fprintf(stderr, "failed to initialize syscalls map: %d\n", err);
		goto cleanup;
	}

	err = syscalls_bpf__attach(obj);
	if (err) {
		fprintf(stderr, "failed to attach BPF programs\n");
		goto cleanup;
	}

	printf("%s\n", "Tracing...");

	if (filtering_criteria == 'c') {
		pid_t pid = fork();
		if (pid == -1) {
			fprintf(stderr, "failed to fork current process\n");
			goto cleanup;
		}
		
		if (pid == 0) {
			// Run command in the child process
			attach_tracer();
			err = execvp(argv[env.command_starting_idx],
				argv + env.command_starting_idx);
			err = execvp(argv[0], argv);
			if (err) {
				fprintf(stderr, "failed to execute command %s: %s\n",
					argv[env.command_starting_idx], strerror(errno));
				return 1;
			}
		}
	}

	// Parent process
	// TODO: Consider changing exiting criteria when exec subcommand
	if (signal(SIGINT, sig_int) == SIG_ERR) {
		fprintf(stderr, "can't set signal handler: %s\n",
			strerror(errno));
		err = 1;
		goto output;
	}

	if (env.duration) {
		time_end = time(NULL) + env.duration;
	}

	/* main */
	while (!exiting) {
		nanosleep(&sleep_duration, NULL);
		if (env.duration && time(NULL) > time_end) {
			goto output;
		}
	}

output:
	syscalls = malloc(NOF_SYSCALLS);
	err = get_syscalls(obj, syscalls);
	if (err) {
		goto cleanup;
	}

	// Print syscall numbers 
	for (int i = 0; i < NOF_SYSCALLS; i++) {
		if (syscalls[i]) {
			printf("%d ", i);
		}
	}
	printf("\n");
	fflush(stdout);

cleanup:
	free(syscalls);
	syscalls_bpf__destroy(obj);

	return err != 0;
}
