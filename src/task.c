#include "task.h"

#include "utils.h"
#include <errno.h>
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
    task->uid = INVALID_UID;
    task->gid = INVALID_GID;
    task->command_and_args = NULL;
    task->filter_type = TASK_FILTER_NONE;
    task->tracing = true;
    task->verbose = false;
    task->trace = (struct task_trace_t){
        .duration = 0,
        .orig_syms = NULL,
        .paths = NULL,
        .syms = NULL,
        .offsets = NULL,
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

int resolve_symbols_to_paths(struct task_t *task) {
    if (!task->trace.num_syms) {
        // Nothing to resolve
        return 0;
    }

    task->trace.paths = calloc(task->trace.num_syms, sizeof(char *));
    task->trace.syms = calloc(task->trace.num_syms, sizeof(char *));
    task->trace.offsets = calloc(task->trace.num_syms, sizeof(size_t));
    if (!task->trace.paths || !task->trace.syms || !task->trace.offsets) {
        perror("Error allocating paths, symbols, and offsets");
        return errno;
    }

    // Resolve symbols to absolute binary paths, symbols, and offsets
    return get_paths_syms_and_offsets(task->trace.orig_syms,
                                      task->trace.num_syms, task->trace.paths,
                                      task->trace.syms, task->trace.offsets);
}

int complete_task_info(struct task_t *task) {
    int err = 0;
    struct app_policy *policy = NULL;

    if (task->filter_type == TASK_FILTER_COMMAND) {
        // Resolve command to absolute binary path
        err = replace_with_absolute_binary_path(&task->command_and_args[0]);
        if (err) {
            return err;
        }
    }

    if (task->tracing) {
        // Resolve symbols to absolute binary paths, symbols, and offsets
        err = resolve_symbols_to_paths(task);
        if (err) {
            return err;
        }
    } else {
        // Import policy from file
        task->enforce.policy = import_policy(task->enforce.profiles_path);
        if (!task->enforce.policy) {
            err = errno;
            fprintf(stderr, "Failed to import policy from %s: %s\n",
                    task->enforce.profiles_path, strerror(err));
            return err;
        }

        policy = task->enforce.policy;

        // Resolve binary path to absolute path
        if (policy->bin) {
            err = replace_with_absolute_binary_path(&policy->bin);
            if (err) {
                return err;
            }

            if (task->filter_type == TASK_FILTER_COMMAND &&
                    strcmp(task->command_and_args[0], policy->bin)) {
                fprintf(stderr, "WARNING: command '%s' does not match policy "
                        "binary '%s'\n", task->command_and_args[0],
                        policy->bin);
            }
        }

        // Resolve attachment probe paths to absolute binary paths
        for (uint32_t i = 0; i < policy->nof_states - 1 /* root state */; i++) {
            err = replace_with_absolute_binary_path(&policy->paths[i]);
            if (err) {
                return err;
            }
        }
    }

    return 0;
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
        for (size_t i = 0; i < task->trace.num_syms; i++) {
            if (task->trace.orig_syms)
                free(task->trace.orig_syms[i]);
            free(task->trace.paths[i]);
            free(task->trace.syms[i]);
        }
        free(task->trace.orig_syms);
        free(task->trace.paths);
        free(task->trace.syms);
        free(task->trace.offsets);
        free(task->trace.output);
    } else {
        free(task->enforce.profiles_path);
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

void print_task(const struct task_t *task, bool is_server_side) {
    if (!task)
        return;

    // Common information
    printf("Tracing:     %d\n", task->tracing);
    printf("Filter type: %d\n", task->filter_type);
    if (task->filter_type != TASK_FILTER_NONE)
        printf("Task ID:     %d\n", task->id);
    if (task->filter_type == TASK_FILTER_COMMAND) {
        if (!is_server_side) {
            printf("User ID:     %d\n", task->uid);
            printf("Group ID:    %d\n", task->gid);
        }
        printf("Command:     ");
        if (task->command_and_args) {
            for (int i = 0; task->command_and_args[i] != NULL; i++)
                printf("%s ", task->command_and_args[i]);
            printf("\n");
        } else {
            printf("(null)\n");
        }
    }
    if (!is_server_side) {
        printf("Verbose:     %d\n", task->verbose);
    }

    if (task->tracing) {
        printf("Mode:        %d\n", task->trace.mode);
        printf("Num syms:    %zu\n", task->trace.num_syms);
        if (!is_server_side) {
            for (int i = 0; i < task->trace.num_syms; i++)
                printf("  orig_syms=%s, path=%s, sym=%s, offset=%zu\n",
                       task->trace.orig_syms[i], task->trace.paths[i],
                       task->trace.syms[i], task->trace.offsets[i]);
            printf("Duration:    %ld\n", task->trace.duration);
            printf("To reduce:   %d\n", task->trace.to_reduce);
            printf("Output:      %s\n", task->trace.output);
        } else {
            for (int i = 0; i < task->trace.num_syms; i++)
                printf("  path=%s, sym=%s, offset=%zu\n", task->trace.paths[i],
                       task->trace.syms[i], task->trace.offsets[i]);
        }
    } else /* enforcement */ {
        printf("Action:      %d\n", task->enforce.action);
        printf("Error code:  %d\n", task->enforce.error_code);
        if (!is_server_side)
            printf("Input:       %s\n", task->enforce.profiles_path);
        printf("Policy:\n");
        print_policy(task->enforce.policy);
    }
}
