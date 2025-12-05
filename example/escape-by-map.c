/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define NUM_ARGS 3

void usage(char *prog) {
	printf("Usage: %s pid fd size\n", prog);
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
	int args[NUM_ARGS], err, pidfd, map_fd;
	void *mem;

	err = parse(argc, argv, args);
	if (err) {
		return 1;
	}

	pidfd = syscall(SYS_pidfd_open, args[0] /* tracer pid */, 0);
	map_fd = syscall(SYS_pidfd_getfd, pidfd, args[1] /* state map fd */, 0);
	if (map_fd < 0) {
		printf("%s\n", strerror(errno));
		return 1;
	}

	mem = mmap(NULL, args[2], PROT_READ | PROT_WRITE, MAP_SHARED, map_fd, 0);
	if (mem == MAP_FAILED) {
		printf("%s: %d\n", strerror(errno), errno);
		return 1;
	}

	printf("Disabling tracing/enforcing...\n");
	memset((char *)mem + 16 /* tracee_task_count offset */, 0, args[2]);
	printf("Done\n");

	munmap(mem, args[2]);
	close(map_fd);
	close(pidfd);

	return 0;
}
