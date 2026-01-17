/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include "session_mgmt.h"

#include "ipc.h"
#include "probes.h"
#include "session.h"
#include "utils.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

int has_support(struct server_cli_args *args, struct task_t *task) {
    // Check if the server configuration supports error-injection actions
    if (args->disable_error_injection && !task->tracing &&
        task->enforce.action != ACTION_LOG) {
        fprintf(stderr, "Server does not support enforcement actions requiring "
                "error injection\n");
        return false;
    }

    // Check if the server configuration supports existing tasks
    if (args->disable_existing_task &&
        task->filter_type != TASK_FILTER_BINARY &&
        task->filter_type != TASK_FILTER_CHILD) {
        fprintf(stderr, "Server does not support existing tasks\n");
        return false;
    }

    return true;
}

int has_permissions(struct ucred *cred, struct task_t *task) {
    uid_t euid; // Effective user id of the target task
    pid_t ppid; // Parent process id of the target task

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
        // Allow only if the client is root
        if (cred->uid != 0 /* root user */) {
            fprintf(stderr, "Client uid %d is not allowed to trace all tasks\n",
                    cred->uid);
            return false;
        }
        break;
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
        // Allow when the client is root or the user id of the target task
        // matches the client user id

        euid = pgetuid(task->id);
        if (euid == INVALID_UID) {
            fprintf(stderr, "Could not find effective uid of pid %d\n",
                    task->id);
            return false;
        }

        if (cred->uid != 0 /* root user */ && euid != cred->uid) {
            fprintf(stderr, "Client uid %d is not allowed to trace/enforce pid "
                    "%d with effective uid %d\n", cred->uid, task->id, euid);
            return false;
        }
        break;
    case TASK_FILTER_UID:
        // Allow when the client is root or the client user id matches the
        // target user id
        if (cred->uid != 0 /* root user */ && task->id != cred->uid) {
            fprintf(stderr,
                    "Client uid %d is not allowed to trace/enforce uid %d\n",
                    cred->uid, task->id);
            return false;
        }
        break;
    case TASK_FILTER_CHILD:
        // Allow request if the task id matches one of the client child
        // processes and the client has r-x permissions on the command binary

        ppid = pgetppid(task->id);
        if (!ppid) {
            fprintf(stderr, "Could not find parent of pid %d\n", task->id);
            return false;
        }

        if (ppid != cred->pid) {
            fprintf(stderr,
                    "Client process (pid %d) is not the parent of pid %d\n",
                    cred->pid, task->id);
            return false;
        }

        if (!has_file_permissions(cred->uid, cred->gid,
                                  task->command_and_args[0], R_OK | X_OK)) {
            fprintf(stderr, "Client uid=%d gid=%d does not have r-x "
                    "permissions on %s\n", cred->uid, cred->gid,
                    task->command_and_args[0]);
            return false;
        }
        break;
    case TASK_FILTER_BINARY:
        // Allow only if the client is root
        if (cred->uid != 0 /* root user */) {
            fprintf(stderr, "Client uid %d is not allowed to trace/enforce by "
                    "binary name\n", cred->uid);
            return false;
        }
        break;
    }

    // Check if the client has r-x permissions on the binary path of the symbols
    char *path;
    if (task->tracing) {
        for (size_t i = 0; i < task->trace.num_probes; i++) {
            path = task->trace.probes[i].path;
            if (!has_file_permissions(cred->uid, cred->gid, path, R_OK | X_OK)) {
                fprintf(stderr, "Client uid=%d gid=%d does not have r-x "
                        "permissions on %s\n", cred->uid, cred->gid, path);
                return false;
            }
        }
    } else if (task->enforce.policy) {
        for (size_t i = 0; i < task->enforce.policy->nof_states - 1; i++) {
            path = task->enforce.policy->probes[i].path;
            if (!has_file_permissions(cred->uid, cred->gid, path, R_OK | X_OK)) {
                fprintf(stderr, "Client uid=%d gid=%d does not have r-- "
                        "permissions on %s\n", cred->uid, cred->gid, path);
                return false;
            }
        }
    }

    return true;
}

uint32_t retrieve_next_session_id(struct bpf_map *session_map,
                                  uint32_t session_id) {
    int err, tentatives = 0;
    struct session session;

    do {
        // Lookup session information
        err = bpf_map__lookup_elem(session_map, &session_id, sizeof(session_id),
                                   &session, sizeof(session), 0);
        if (err) {
            fprintf(stderr, "failed to lookup session info with id %u: %s\n",
                    session_id, strerror(-err));
            return INVALID_SESSION_ID;
        }

        // Update next available session id
        session_id = (session_id + 1) % MAX_SESSIONS;

        tentatives++;
    } while (session.is_active && tentatives < MAX_SESSIONS);

    if (tentatives == MAX_SESSIONS) {
        fprintf(stderr, "no available session identifiers\n");
        return INVALID_SESSION_ID;
    }

    return session_id;
}

int add_session_info(struct bpf_map *session_map, uint32_t session_id,
                     struct task_t *task) {
    struct session session = {
        .id = session_id,
        .is_tracing = task->tracing,
        .is_stacking = is_stacking(task),
        .filter_type = task->filter_type,
        .filter_id = task->id,
        .action = task->enforce.action,
        .error_code = task->enforce.error_code,
        .is_attached = false,
        .tracee_task_count = 0,
        .is_active = true,
    };

    return bpf_map__update_elem(session_map, &session_id, sizeof(session_id),
                                &session, sizeof(session), 0);
}

int del_session_info(struct bpf_map *session_map, uint32_t session_id) {
    int err;
    struct session session = {
        .is_active = false, // Mark session as inactive
    };

    err = bpf_map__update_elem(session_map, &session_id, sizeof(session_id),
                               &session, sizeof(session), 0);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to reset session map: %s\n", strerror(err));
    }

    return err;
}

int add_session_states(struct bpf_map *state_map, uint32_t session_id,
                       struct task_t *task) {
    int inner_state_map_fd = -1;
    int err = 0;
    uint32_t nof_states;

    // Create session-dedicated state map

    // It is possibile to reduce the memory usage by creating inner maps with a
    // number of entries equal to the number of states required by the task.
    // However, this would require to set the BPF_F_INNER_MAP flag, which
    // introduces a small overhead during map lookup operations (see
    // https://docs.ebpf.io/linux/syscall/BPF_MAP_CREATE/#bpf_f_inner_map). An
    // implementation of this optimization was done in commit 5ea2dec, but was
    // later reverted to accomplish better performance
    inner_state_map_fd = bpf_map_create(
        BPF_MAP_TYPE_ARRAY, NULL, sizeof(uint32_t), sizeof(struct app_state),
        MAX_STATES, NULL
    );
    if (inner_state_map_fd < 0) {
        err = inner_state_map_fd;
        fprintf(stderr, "failed to create session-dedicated state map: %s\n",
                strerror(-err));
        goto cleanup;
    }

    // Initialize states
    if (task->tracing) {
        nof_states = get_nof_states(task);
        err = init_empty_states(inner_state_map_fd, nof_states);
    } else if (task->enforce.policy) {
        err = init_states(inner_state_map_fd, task->enforce.policy);
    } else {
        err = -EINVAL; // Enforcement mode without a valid policy
    }
    if (err) {
        fprintf(stderr,
                "failed to initialize session-dedicated state map: %s\n",
                strerror(-err));
        goto cleanup;
    }

    // Insert session-dedicated state map into the state map
    err = bpf_map__update_elem(state_map, &session_id, sizeof(session_id),
                               &inner_state_map_fd, sizeof(inner_state_map_fd),
                               0);
    if (err) {
        fprintf(stderr, "failed to insert session-dedicated state map: %s\n",
                strerror(-err));
        goto cleanup;
    }

cleanup:
    close(inner_state_map_fd);
    return err;
}

int add_filter_info(struct syscomb_bpf *skel, uint32_t session_id,
                    struct bpf_link **session_links, struct task_t *task) {
    int err = 0;
    struct filter filter;
    uint32_t existing_session_id;
    struct stat st;
    struct bin_filter bin_filter;
    pid_t pid;

    // NOTE: Here, we do not allow to enable the same filtering criteria
    // multiple times, since the new session would override the previous one
    // leading to an inconsistent state. Nonetheless, this does not prevent a
    // previously configured broader session to 'steal' tasks from a new
    // narrower one, since we assume each task can be associated with a single
    // tracing/enforcement session

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
        // Filter by none, pid, tid, or uid

        filter = (struct filter){
            .filter_type = task->filter_type,
            .id = (task->filter_type != TASK_FILTER_NONE ? task->id : 0),
        };

        // Check if there is already an equivalent filtering session active
        err = bpf_map__lookup_elem(skel->maps.rev_idx_session_map, &filter,
                                   sizeof(filter), &existing_session_id,
                                   sizeof(existing_session_id), 0);
        if (err && err != -ENOENT) {
            fprintf(stderr, "failed to lookup filtering session: %s\n",
                    strerror(-err));
            break;
        } else if (!err) {
            fprintf(stderr,
                    "there is already an active filtering session (id=%u) for "
                    "filter type %d and id %u\n", existing_session_id,
                    filter.filter_type, filter.id);
            err = -EALREADY;
            break;
        }

        // Activate filtering session
        err = bpf_map__update_elem(skel->maps.rev_idx_session_map, &filter,
                                   sizeof(filter), &session_id,
                                   sizeof(session_id), 0);
        if (err) {
            fprintf(stderr, "failed to activate filtering session: %s\n",
                    strerror(-err));
        }
        break;
    case TASK_FILTER_BINARY:
        // Filter by binary name

        // Retrieve inode and device id of the binary executable
        if (stat(task->command_and_args[0], &st) == -1) {
            fprintf(stderr, "failed to retrieve file info for %s: %s\n",
                    task->command_and_args[0], strerror(errno));
            err = -errno;
            break;
        }

        bin_filter = (struct bin_filter){
            .inode = st.st_ino,
            .dev_id = st.st_dev,
        };

        // Check if there is already an equivalent filtering session active
        // TODO: Use a user-space hash map for this operation
        err = bpf_map__lookup_elem(skel->maps.rev_idx_bin_session_map,
                                   &bin_filter, sizeof(bin_filter),
                                   &existing_session_id,
                                   sizeof(existing_session_id), 0);
        if (err && err != -ENOENT) {
            fprintf(stderr, "failed to lookup filtering session: %s\n",
                    strerror(-err));
            break;
        } else if (!err) {
            fprintf(stderr,
                    "there is already an active filtering session (id=%u) for "
                    "binary filtering and binary (inode %lu, dev %lu)\n",
                    existing_session_id, bin_filter.inode, bin_filter.dev_id);
            err = -EALREADY;
            break;
        }

        // Insert information about the binary filtering session
        // NOTE: Used only to keep track of active binary filtering sessions on
        // the user-space side
        err = bpf_map__update_elem(skel->maps.rev_idx_bin_session_map,
                                   &bin_filter, sizeof(bin_filter), &session_id,
                                   sizeof(session_id), 0);
        if (err) {
            fprintf(stderr, "failed to mark existance of the binary filtering "
                    "session: %s\n", strerror(-err));
        }

        // TODO: Ensure the entry probes filtering by binary have higher priority
        // than those of child processes (otherwise child processes can bypass
        // binary filtering)

        // Fallthrough to attach the uprobe and activate the binary filtering
        // session
    case TASK_FILTER_CHILD:
        // Trace by command or by command and process ID of the child process
        // Attach uprobe to the entry point of the command
        pid = (task->filter_type == TASK_FILTER_BINARY) ? -1 : task->id;
        err = attach_entry_point_uprobe(
            skel->progs.enable_process_tracing,
            pid /* either all pids or child process pid */,
            session_id,
            task->command_and_args[0],
            &session_links[UPROBE_ENABLE_PROCESS_TRACING]
        );
        if (err) {
            fprintf(stderr, "failed to attach entry point uprobe: %s\n",
                    strerror(-err));
        }
        break;
    }

    return err;
}

int del_filter_info(struct syscomb_bpf *skel, struct bpf_link **session_links,
                    struct task_t *task) {
    int err = 0;
    struct filter filter;
    struct stat st;
    struct bin_filter bin_filter;

    switch (task->filter_type) {
    case TASK_FILTER_NONE:
    case TASK_FILTER_PID:
    case TASK_FILTER_TID:
    case TASK_FILTER_UID:
        filter = (struct filter){
            .filter_type = task->filter_type,
            .id = (task->filter_type != TASK_FILTER_NONE ? task->id : 0),
        };
        err = bpf_map__delete_elem(skel->maps.rev_idx_session_map, &filter,
                                   sizeof(filter), 0);
        break;
    case TASK_FILTER_BINARY:
        // Retrieve inode and device id of the binary executable
        if (stat(task->command_and_args[0], &st) == -1) {
            fprintf(stderr, "failed to retrieve file info for %s: %s\n",
                    task->command_and_args[0], strerror(errno));
            err = -errno;
            break;
        }

        bin_filter = (struct bin_filter){
            .inode = st.st_ino,
            .dev_id = st.st_dev,
        };

        err = bpf_map__delete_elem(skel->maps.rev_idx_bin_session_map,
                                   &bin_filter, sizeof(bin_filter), 0);
        if (err) {
            fprintf(stderr, "failed to remove binary filtering session info: "
                    "%s\n", strerror(-err));
            break;
        }

        // Fallthrough to detach the uprobe and deactivate the binary filtering
        // session
    case TASK_FILTER_CHILD:
        // Detach uprobe from the entry point of the command
        if (session_links[UPROBE_ENABLE_PROCESS_TRACING]) {
            err = bpf_link__destroy(session_links[UPROBE_ENABLE_PROCESS_TRACING]);
            if (err) {
                fprintf(stderr, "failed to detach entry point uprobe: %s\n",
                        strerror(-err));
            }
        }
        break;
    }

    return err;
}

struct app_policy *get_session_policy(struct bpf_map *state_map,
                                      uint32_t session_id,
                                      struct task_t *task) {
    int err, inner_map_id, inner_map_fd;
    struct app_policy *policy = NULL;

    // Get session-specific state map
    err = bpf_map__lookup_elem(state_map, &session_id, sizeof(session_id),
                               &inner_map_id, sizeof(inner_map_id), 0);
    if (err) {
        errno = -err;
        fprintf(stderr, "failed to retrieve inner state map id: %s\n",
                strerror(-err));
        return NULL;
    }

    inner_map_fd = bpf_map_get_fd_by_id(inner_map_id);
    if (inner_map_fd < 0) {
        errno = -inner_map_fd;
        fprintf(stderr, "failed to retrieve inner state map fd: %s\n",
                strerror(-inner_map_fd));
        return NULL;
    }

    // Export traced policy
    policy = get_policy(task, inner_map_fd);

    close(inner_map_fd);
    return policy;
}
