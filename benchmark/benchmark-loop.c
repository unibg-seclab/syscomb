/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long duration, repetitions;
    struct timespec start, end;

    if (argc != 2) {
        fprintf(stderr, "Missing argument number of repetitions");
        return 1;
    }
    
    repetitions = strtol(argv[1], NULL, 10);

    while(true) {
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start);
        for (int i = 0; i < repetitions; i++) {
            getpid();
        }
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &end);

        duration = 1000000000 * (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec);
        printf("Total test duration: %ld \n", duration);
        printf("Single getpid duration: %ld \n", duration / repetitions);
        fflush(stdout);
    }

    // FILE *fp = fopen("bench.output", "w");
    // if (fp == NULL) {
    //     printf("Error opening the file bench.output");
    //     return 1;
    // }
    // fprintf(fp, "Total test duration: %ld \n", duration);
    // fprintf(fp, "Single getpid duration: %ld \n", duration / repetitions);
    // fclose(fp);

    return 0;
}