/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int open_wrap(char *path) {
	return open(path, O_CREAT | O_RDONLY, 00644);
}

void usleep_wrap() {
	usleep(1000 * 300);
}

void close_wrap(int fd) {
	close(fd);
}

int main() {
	while (true) {
		printf("Opening test.txt...\n");
		int fd = open_wrap("test.txt");
		assert(fd != -1);
		printf("test.txt opened, fd=%d\n", fd);

		usleep_wrap();

		printf("Closing test.txt...\n");
		close_wrap(fd);
		printf("test.txt closed\n");
	}
	return 0;
}
