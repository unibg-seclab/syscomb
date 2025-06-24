/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>

#define NUM_ARGS 2
// #define NUM_ARGS 3

void usage(char *prog) {
	printf("Usage: %s pid fd\n", prog);
}

int parse(int argc, char **argv, int *args) {
	if (argc != NUM_ARGS + 1) {
		usage(argv[0]);
		return 1;
	}

	for (int i = 0; i < NUM_ARGS; i++) {
		errno = 0;
		args[i] = strtol(argv[i + 1], NULL, 10);
		if (errno || args[i] < 0) {
			fprintf(stderr, "Invalid argument %s\n", argv[i]);
			usage(argv[0]);
			return 1;
		}
	}

	return 0;
}

int main(int argc, char **argv) {
	int args[NUM_ARGS], err, pidfd, perf_event_fd/*, prog_fd*/;

	err = parse(argc, argv, args);
	if (err) {
		return 1;
	}

	pidfd = syscall(SYS_pidfd_open, args[0] /* tracer pid */, 0);
	perf_event_fd = syscall(SYS_pidfd_getfd, pidfd, args[1] /* perf event fd */, 0);
	if (perf_event_fd < 0) {
		printf("%s\n", strerror(errno));
		return 1;
	}

	err = ioctl(perf_event_fd, PERF_EVENT_IOC_DISABLE);
	if (err < 0) {
		printf("%s\n", strerror(errno));
		return 1;
	}

	// prog_fd = syscall(SYS_pidfd_getfd, pidfd, args[2] /* prog fd */, 0);
	// if (prog_fd < 0) {
	// 	printf("%s\n", strerror(errno));
	// 	return 1;
	// }

	// ioctl(perf_event_fd, PERF_EVENT_IOC_SET_BPF, prog_fd);
	// err = ioctl(perf_event_fd, PERF_EVENT_IOC_ENABLE, 0);
	// if (err < 0) {
	// 	printf("%s\n", strerror(errno));
	// 	return 1;
	// }

	return 0;
}
