#include "task.h"

#include <asm-generic/errno-base.h>
#include <stdio.h>
#include <stdlib.h>

struct task_t *make_task() {
    struct task_t *task = malloc(sizeof(struct task_t));
    if (task == NULL) {
        perror("No memory left");
        return NULL;
    }

    return task;
}

void task_set_defaults(struct task_t *task) {
    if (!task)
        return;

    task->id = INVALID_ID;
    task->command_and_args = NULL;
    task->filter_type = TASK_FILTER_NONE;
    task->keep_root = false;
    task->tracing = true;
    task->verbose = false;
    task->trace = (struct task_trace_t){
        .duration = 0,
        .syms = NULL,
        .num_syms = 0,
        .output = NULL,
        .mode = MODE_SECCOMP,
        .to_reduce = false,
    };
    task->enforce = (struct task_enforce_t){
        .profiles_path = NULL,
        .action = ACTION_ERRNO,
        .error_code = EPERM,
        .policy = NULL,
    };
}

void free_task(struct task_t *task) {
    if (!task)
        return;

    if (task->filter_type == TASK_FILTER_COMMAND && task->command_and_args) {
        for (size_t i = 0; task->command_and_args[i] != NULL; i++) {
            free(task->command_and_args[i]);
        }
        free(task->command_and_args);
    }

    if (task->tracing) {
        if (task->trace.syms) {
            for (size_t i = 0; i < task->trace.num_syms; i++) {
                free(task->trace.syms[i]);
            }
            free(task->trace.syms);
        }
    } else {
        free_policy(task->enforce.policy);
    }

    free(task);
}

uint32_t get_nof_states(const struct task_t *task) {
    if (!task)
        return 0;

    if (task->tracing)
        return task->trace.num_syms + 1 /* root state */;
    else if (task->enforce.policy)
        return task->enforce.policy->nof_states;

    return 0;
}

bool is_stacking(const struct task_t *task) {
    if (!task)
        return false;

    if (task->tracing)
        return task->trace.mode == MODE_STACKING;
    else if (task->enforce.policy)
        return task->enforce.policy->mode == MODE_STACKING;

    return false;
}

void print_task(const struct task_t *task) {
    if (!task)
        return;

    printf("Task ID: %u\n", task->id);
    printf("Filter type: %d\n", task->filter_type);
    if (task->filter_type != TASK_FILTER_NONE &&
            task->filter_type != TASK_FILTER_COMMAND)
        printf("ID:          %d\n", task->id);
    if (task->filter_type == TASK_FILTER_COMMAND)
        printf("Command:     %s\n",
               task->command_and_args ? task->command_and_args[0] : NULL);
    printf("Keep root:   %d\n", task->keep_root);
    printf("Tracing:     %d\n", task->tracing);
    if (task->tracing) {
        printf("Mode:        %d\n", task->trace.mode);
        printf("Num syms:    %zu\n", task->trace.num_syms);
        for (int i = 0; i < task->trace.num_syms; i++) {
            printf("  %s\n", task->trace.syms[i]);
        }
        printf("Duration:    %ld\n", task->trace.duration);
        printf("To reduce:   %d\n", task->trace.to_reduce);
    } else {
        printf("Action:      %d\n", task->enforce.action);
        printf("Error code:  %d\n", task->enforce.error_code);
        print_policy(task->enforce.policy);
    }
}
