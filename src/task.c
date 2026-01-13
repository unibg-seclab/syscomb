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
    task->binary = NULL;
    task->uid = INVALID_UID;
    task->gid = INVALID_GID;
    task->command_and_args = NULL;
    task->filter_type = TASK_FILTER_NONE;
    task->tracing = true;
    task->verbose = false;
    task->trace = (struct task_trace_t){
        .duration = 0,
        .probes = NULL,
        .num_probes = 0,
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

int resolve_strs_to_probes(struct task_t *task) {
    struct app_probe *probe;
    int err;

    if (!task->trace.num_probes) {
        // Nothing to resolve
        return 0;
    }

    // Resolve symbols to absolute binary paths, symbols, and offsets
    for (size_t i = 0; i < task->trace.num_probes; i++) {
        probe = &task->trace.probes[i];
        err = get_path_sym_and_offset(probe->str, &probe->path, &probe->symbol,
                                      &probe->offset);
        if (err) {
            return err;
        }
    }

    return 0;
}

int complete_task_info(struct task_t *task) {
    int err = 0;
    struct app_policy *policy = NULL;

    if (task->filter_type == TASK_FILTER_BINARY) {
        // Resolve binary to absolute binary path
        err = replace_with_absolute_binary_path(&task->binary);
        if (err) {
            return err;
        }
    } else if (task->filter_type == TASK_FILTER_CHILD) {
        // Resolve command to absolute binary path
        err = replace_with_absolute_binary_path(&task->command_and_args[0]);
        if (err) {
            return err;
        }
    }

    if (task->tracing) {
        // Resolve symbols to absolute binary paths, symbols, and offsets
        err = resolve_strs_to_probes(task);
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

            if (task->filter_type == TASK_FILTER_CHILD &&
                    strcmp(task->command_and_args[0], policy->bin)) {
                fprintf(stderr, "WARNING: command '%s' does not match policy "
                        "binary '%s'\n", task->command_and_args[0],
                        policy->bin);
            }
        }

        // Resolve attachment probe paths to absolute binary paths
        for (uint32_t i = 0; i < policy->nof_states - 1 /* root state */; i++) {
            err = replace_with_absolute_binary_path(&policy->probes[i].path);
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

    free(task->binary);

    if (task->command_and_args) {
        for (size_t i = 0; task->command_and_args[i] != NULL; i++) {
            free(task->command_and_args[i]);
        }
        free(task->command_and_args);
    }

    if (task->tracing) {
        for (size_t i = 0; i < task->trace.num_probes; i++) {
            free(task->trace.probes[i].str);
            free(task->trace.probes[i].path);
            free(task->trace.probes[i].symbol);
        }
        free(task->trace.probes);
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
        return task->trace.num_probes + 1 /* root state */;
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
    if (task->filter_type == TASK_FILTER_BINARY)
        printf("Binary:      %s\n", task->binary);
    else if (task->filter_type != TASK_FILTER_NONE)
        printf("Task ID:     %d\n", task->id);
    if (task->filter_type == TASK_FILTER_CHILD) {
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
    if (!is_server_side)
        printf("Verbose:     %d\n", task->verbose);

    if (task->tracing) {
        printf("Mode:        %d\n", task->trace.mode);
        printf("Num syms:    %zu\n", task->trace.num_probes);
        if (!is_server_side) {
            for (int i = 0; i < task->trace.num_probes; i++)
                printf("  orig_syms=%s, path=%s, sym=%s, offset=%zu\n",
                       task->trace.probes[i].str, task->trace.probes[i].path,
                       task->trace.probes[i].symbol,
                       task->trace.probes[i].offset);
            printf("Duration:    %ld\n", task->trace.duration);
            printf("To reduce:   %d\n", task->trace.to_reduce);
            printf("Output:      %s\n", task->trace.output);
        } else {
            for (int i = 0; i < task->trace.num_probes; i++)
                printf("  path=%s, sym=%s, offset=%zu\n",
                       task->trace.probes[i].path, task->trace.probes[i].symbol,
                       task->trace.probes[i].offset);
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
