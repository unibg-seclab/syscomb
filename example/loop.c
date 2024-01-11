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

int main() {
	while (true) {
		printf("Opening test.txt...\n");

		int fd = open("test.txt", O_CREAT | O_RDONLY, 00644);
		assert(fd != -1);
		printf("test.txt opened, fd=%d\n", fd);

		usleep(1000 * 300);

		printf("Closing test.txt...\n");
		close(fd);
		printf("test.txt closed\n");
	}
	return 0;
}
