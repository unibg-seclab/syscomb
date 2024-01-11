/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscalls.h"
#include "syscalls.skel.h"

static volatile sig_atomic_t exiting = 0;

static struct env {
	bool verbose;
} env;

const char *argp_program_version = "syscalls 0.1";
const char *argp_program_bug_address =
	"https://github.com/iovisor/bcc/tree/master/libbpf-tools";
const char argp_program_doc[] =
	"Trace open family syscalls\n"
	"\n"
	"USAGE: syscalls [-h] [-v]\n"
	"\n"
	"EXAMPLES:\n"
	"    ./syscalls           # trace syscalls\n"
	"";

static const struct argp_option opts[] = {
	{ NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
	{ "verbose", 'v', NULL, 0, "Verbose debug output" },
	{},
};

static error_t parse_arg(int key, char *arg, struct argp_state *state)
{
	switch (key) {
	case 'h':
		argp_usage(state);
		break;
	case 'v':
		env.verbose = true;
		break;
	case ARGP_KEY_ARG:
		fprintf(stderr,
			"Unrecognized positional argument: %s\n", arg);
		argp_usage(state);
		errno = 0;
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

int main(int argc, char **argv)
{
	LIBBPF_OPTS(bpf_object_open_opts, open_opts);
	static const struct argp argp = {
		.options = opts,
		.parser = parse_arg,
		.doc = argp_program_doc,
	};
	struct syscalls_bpf *obj;
	__u64 time_end = 0;
	int err;

	err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
	if (err)
		return err;

	libbpf_set_print(libbpf_print_fn);

	obj = syscalls_bpf__open_opts(&open_opts);
	if (!obj) {
		fprintf(stderr, "failed to open BPF object\n");
		return 1;
	}

	err = syscalls_bpf__load(obj);
	if (err) {
		fprintf(stderr, "failed to load BPF object: %d\n", err);
		goto cleanup;
	}

	err = syscalls_bpf__attach(obj);
	if (err) {
		fprintf(stderr, "failed to attach BPF programs\n");
		goto cleanup;
	}

	printf("%s\n", "Tracing...");

	if (signal(SIGINT, sig_int) == SIG_ERR) {
		fprintf(stderr, "can't set signal handler: %s\n",
			strerror(errno));
		err = 1;
		goto cleanup;
	}

	/* main: poll */
	while (!exiting) {
		struct timespec duration = { .tv_sec = 0, .tv_nsec = 100 * 1000000 };
		nanosleep(&duration, NULL);
	}

cleanup:
	int ret;
	char value;
	for (uint32_t i = 0; i < NOF_SYSCALLS; i++) {
		// if (obj->bss->syscalls[i]) {
		// 	printf("%d ", i);
		// }
		ret = bpf_map__lookup_elem(obj->maps.syscalls_map, &i,
			sizeof(uint32_t), &value, sizeof(char), 0);
		if (ret) {
			fprintf(stderr, "failed to lookup element in map\n");
			goto cleanup;
		}

		if (value) {
			printf("%d ", i);
		}
	}
	printf("\n");
	fflush(stdout);

	syscalls_bpf__destroy(obj);

	return err != 0;
}
