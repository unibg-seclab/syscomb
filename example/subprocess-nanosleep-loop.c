/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const struct timespec sleep_duration = {
	.tv_sec = 0,
	.tv_nsec = 100 * 1000000
};

int main () {
	pid_t pid;
	pid = fork();
	if (pid == -1) {
		fprintf(stderr, "failed to fork current process\n");
		return 0;
	}
	
	if (pid == 0) {
		while (1) {
			nanosleep(&sleep_duration, NULL);
		}

		return 0;
	}

	wait(NULL);
    return 0;
} 
