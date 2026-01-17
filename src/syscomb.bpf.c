/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "config.h"
#include "policy.h"
#include "session.h"

/* From include/uapi/asm-generic/signal.h */
#define SIGKILL 9

/* From arch/x86/include/asm/thread_info.h */
#define TS_COMPAT 0x0002 /* 32bit syscall active (64BIT) */

/*
 * By disabling tracing/enforcement of existing tasks, we significantly reduce
 * the syscall overhead for all those tasks that are not affected by the
 * tracing/enforcement sessions. Moreover, we avoid situations where the same
 * task should be traced/enforced by multiple sessions, but it is not, since we
 * only associate a task with a single tracing/enforcement session
 */
const volatile bool disable_existing_task = false;

/*
 * Reverse index to identify if a task is associated with a tracing/enforcing
 * session based on existing task filtering criteria and the task identifier
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct filter);
    __type(value, u32 /* session id */);
    __uint(max_entries, MAX_SESSIONS);
} rev_idx_session_map SEC(".maps");


/*
 * Reverse index to identify if a tracing/enforcing session based on binary
 * filtering criteria already exists
 *
 * Used only to keep track of active binary filtering sessions on the user-space
 * side (this could be done without involving BPF maps)
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct bin_filter);
    __type(value, u32 /* session id */);
    __uint(max_entries, MAX_SESSIONS);
} rev_idx_bin_session_map SEC(".maps");

/*
 * Keep information about the tracing/enforcement sessions
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32 /* session id */);
    __type(value, struct session);
    __uint(max_entries, MAX_SESSIONS);
} session_map SEC(".maps");

/*
 * Necessary information about the tracee task
 */
struct tracee_item {
    /* Identifier of the tracing/enforcement session */
    u32 session_id;

    /*
     * Identifier of the previous tracing/enforcement session overwritten by a
     * binary filtering session
     *
     * When a task associated with the binary filtering sessions executes a new
     * binary, this field is used to restore the previous session. If a previous
     * session does not exist, this field should be set to INVALID_SESSION_ID
     */
    u32 prev_session_id;

    /*
     * For seccomp mode: a reference to the syscall profile (i.e., an identifier
     * of the current application state)
     * For stacking mode: head of the syscall profile stack for stacking mode
     */
    u32 state_id;
};

/*
 * Keep track of the tasks to trace
 *
 * NOTE: In the current version of the code we are assuming that each task is
 * associated with a single tracing/enforcement session. If multiple sessions
 * are needed, the value type should be changed to an array of tracee items.
 */
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, struct tracee_item);
} tracee_map SEC(".maps");

/*
 * Keep information about the application state and the number of consecutive
 * times we entered it due to recursive calls
 * This is an attempt to avoid consuming the entire stack with recursive state
 * transitions functions
 */
struct stack_item {
    u32 state_id;
    u32 count;
};

/*
 * Wrapper structure necessary to inform the verifier about the use of an array
 * to hold the stack of the application state identifiers
 */
struct stack {
    struct stack_item items[MAX_STACK_DEPTH];
};

/*
 * Stack holding the syscall profile identifiers
 *
 * NOTE: In the current version of the code we are assuming that each task is
 * associated with a single tracing/enforcement session. If multiple sessions
 * are needed, the value type should be changed to an array of stacks.
 */
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, struct stack);
} stack_map SEC(".maps");

/*
 * Keep information about the application states (i.e., syscalls and next
 * possible states)
 *
 * The implementation uses a map of maps structure for performance and memory
 * usage optimization. Indeed, an implementation of this map with the use of a
 * single hash map with composite keys (i.e., session id and state id) was done
 * in commit 1add7f1, but was later reverted to accomplish better performance
 * and memory usage
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __type(key, u32 /* session id */);
    __type(value, u32 /* inner map file descriptor */);
    __uint(max_entries, MAX_SESSIONS);
    /* anonymous inner map */
    __array(
        values, struct {
            __uint(type, BPF_MAP_TYPE_ARRAY);
            __uint(key_size, sizeof(u32 /* state id */));
            __uint(value_size, sizeof(struct app_state));
            __uint(max_entries, MAX_STATES);
        });
} state_map SEC(".maps");

/*
 * Add task to the tracee task set (seccomp mode)
 */
struct tracee_item *add_seccomp_tracee(struct task_struct *task,
                                       struct task_struct *parent,
                                       struct tracee_item *ids) {
    struct tracee_item *ptr;

    if (!parent) {
        // New tracee
        ptr = ids;
    } else {
        // Inherit tracee information from the parent
        ptr = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    }

    return bpf_task_storage_get(&tracee_map, task, ptr,
                                BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/*
 * Add task to the tracee task set (stacking mode)
 */
struct tracee_item *add_stacking_tracee(struct task_struct *task,
                                        struct task_struct *parent,
                                        struct tracee_item *ids) {
    struct tracee_item *stack_head, *parent_stack_head;
    struct stack *stack, *parent_stack;

    if (!parent) {
        // New tracee
        // Init session id and stack head
        stack_head = bpf_task_storage_get(&tracee_map, task, ids,
                                          BPF_LOCAL_STORAGE_GET_F_CREATE);

        // Init stack with root state
        // To avoid issues with the BPF stack limits we let the
        // bpf_task_storage_get helper create a zero initalized stack
        // Then we update it with the state_id and count information

        stack = bpf_task_storage_get(&stack_map, task, NULL,
                                     BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!stack_head || !stack) {
            return NULL;
        }

        stack->items[0] = (struct stack_item){
            .state_id = 0 /* root state */,
            .count = 1
        };

        return stack_head;
    }

    // Inherit stack from the parent

    // NOTE: This happens when the parent task executes fork/clone
    // syscalls, so we can safely copy the parent stack without
    // concurrency issues

    // Get parent stack
    parent_stack_head = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    parent_stack = bpf_task_storage_get(&stack_map, parent, NULL, 0);
    if (!parent_stack || parent_stack_head) {
        return NULL;
    }

    // Copy parent stack
    stack_head = bpf_task_storage_get(&tracee_map, task, parent_stack_head,
                                      BPF_LOCAL_STORAGE_GET_F_CREATE);
    stack = bpf_task_storage_get(&stack_map, task, parent_stack,
                                 BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!stack_head || !stack) {
        return NULL;
    }

    return stack_head;
}

/*
 * Add task to the tracee task set
 */
static struct tracee_item *add_tracee(struct session *session,
                                      struct task_struct *task,
                                      struct task_struct *parent,
                                      struct tracee_item *ids) {
    struct tracee_item *ret = NULL;

    if (!session->is_stacking) {
        ret = add_seccomp_tracee(task, parent, ids);
    } else {
        ret = add_stacking_tracee(task, parent, ids);
    }

    if (ret) {
        session->is_attached = true;
        __sync_fetch_and_add(&session->tracee_task_count, 1);
    }

    return ret;
}

/*
 * Enable tracing at the entry point of the process
 */
SEC("uprobe")
int enable_process_tracing(struct pt_regs *ctx) {
    u32 session_id;
    struct session *session;
    struct task_struct *task;
    struct tracee_item *item, ids;

    session_id = (u32)bpf_get_attach_cookie(ctx);

    session = bpf_map_lookup_elem(&session_map, &session_id);
    if (!session) {
        bpf_printk("Error looking up session information");
        return 1;
    }

    if (session->filter_type == TASK_FILTER_BINARY ||
        (session->filter_type == TASK_FILTER_CHILD && !session->is_attached)) {
        task = bpf_get_current_task_btf();

        item = bpf_task_storage_get(&tracee_map, task, NULL, 0);
        if (item /* is tracee */ &&
            session->filter_type == TASK_FILTER_BINARY) {
            // Store previous session id to allow restoring it later
            item->prev_session_id = item->session_id;
            // Overwrite existing session id with the session id of the binary
            // filtering session. This ensures that the binary filtering session
            // has priority over any other filtering session
            item->session_id = session_id;
            // Mark the sessions as attached and increment the tracee task count
            session->is_attached = true;
            __sync_fetch_and_add(&session->tracee_task_count, 1);
            return 0;
        }

        // Mark current task as a tracee
        ids = (struct tracee_item){
            .session_id = session_id,
            .prev_session_id = INVALID_SESSION_ID,
            .state_id = 0 /* root state */
        };
        item = add_tracee(session, task, NULL, &ids);
        if (!item) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }
    return 0;
}

/*
 * Inherit tracee status from the parent task
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(inherit_state_info, struct task_struct *parent,
             struct task_struct *child) {
    struct tracee_item *item, *success;
    struct session *session;

    item = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    if (item /* is tracee */) {
        session = bpf_map_lookup_elem(&session_map, &item->session_id);
        if (!session) {
            bpf_printk("Error looking up session information");
            return 1;
        }

        success = add_tracee(session, child, parent, item);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }

    return 0;
}

/*
 * Disable tracing of a binary session whenever a new binary is being executed
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(disable_process_tracing, struct task_struct *task,
             pid_t old_pid, struct linux_binprm *bprm) {
    struct tracee_item *ids;
    struct session *session;

    ids = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (ids /* is tracee */) {
        session = bpf_map_lookup_elem(&session_map, &ids->session_id);
        if (!session) {
            bpf_printk("Error looking up session information");
            return 1;
        }

        if (session->filter_type == TASK_FILTER_BINARY) {
            if (ids->prev_session_id == INVALID_SESSION_ID) {
                // No previous session to restore, so remove task from tracee
                // task set
                bpf_task_storage_delete(&tracee_map, task);
            } else {
                // Restore previous session id
                ids->session_id = ids->prev_session_id;
                ids->prev_session_id = INVALID_SESSION_ID;
            }

            __sync_fetch_and_add(&session->tracee_task_count, -1);
        }
    }

    return 0;
}

int decrease_session_tracee_task_count(u32 session_id) {
    struct session *session;

    if (session_id == INVALID_SESSION_ID) {
        return 0;
    }

    session = bpf_map_lookup_elem(&session_map, &session_id);
    if (!session) {
        bpf_printk("Error looking up session information");
        return 1;
    }

    __sync_fetch_and_add(&session->tracee_task_count, -1);

    return 0;
}

/*
 * Cleanup tracee task
 *
 * NOTE: Disabling tracing on task exit is not necessary since when a task is
 * deleted, the entry for that task is automatically removed.
 *
 * See: https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_TASK_STORAGE/
 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(decrease_tracee_task_count, struct task_struct *task) {
    struct tracee_item *ids;

    ids = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (ids /* is tracee */) {
        decrease_session_tracee_task_count(ids->session_id);
        decrease_session_tracee_task_count(ids->prev_session_id);
    }

    return 0;
}

static __always_inline bool valid_uid(uid_t uid) {
    return uid != INVALID_UID;
}

/*
 * Determine if the current existing task should be traced/enforced and return
 * the associated session id
 *
 * NOTE: Here, we can return as soon as we find a matching filter because each
 * task can be associated with a single tracing/enforcement session. If multiple
 * sessions are needed, we should continue the search and return an array of
 * session ids.
 */
static u32 *to_trace(struct task_struct *task) {
    struct no_filter_session *no_filter_session;
    enum task_filter_t filter_type;
    struct filter key;
    u32 *session_id;

    if (disable_existing_task) {
        // When tracing/enforcement of existing tasks is disabled, an existing
        // task should never return a valid session id
        return NULL;
    }

    // Handle filtering tracing/enforcement sessions
    for (filter_type = TASK_FILTER_NONE; filter_type <= TASK_FILTER_UID;
         filter_type++) {
        key.filter_type = filter_type;
        switch (filter_type) {
        case TASK_FILTER_NONE:
            key.id = 0;
            break;
        case TASK_FILTER_PID:
            key.id = (u32)task->tgid;
            break;
        case TASK_FILTER_TID:
            key.id = (u32)task->pid;
            break;
        case TASK_FILTER_UID:
            key.id = (u32)bpf_get_current_uid_gid();
            break;
        default:
            // Skip filter types unrelated with the reverse index
            continue;
        }

        // Lookup reverse index for a matching filter
        session_id = bpf_map_lookup_elem(&rev_idx_session_map, &key);
        if (session_id) {
            // Exit on the first matching filter
            return session_id;
        }
    }

    return NULL;
}

/*
 * Keep track of the transition between application states
 */
int register_transition(u32 session_id, u32 from, u32 to) {
    struct bpf_map *inner_state_map;
    struct app_state *state;

    inner_state_map = bpf_map_lookup_elem(&state_map, &session_id);
    if (!inner_state_map) {
        bpf_printk("Error retrieving inner state map");
        return 1;
    }

    state = bpf_map_lookup_elem(inner_state_map, &from);
    if (!state) {
        bpf_printk("Error retrieving application state");
        return 1;
    }

    if (to >= MAX_STATES) {
        bpf_printk("Error state identifier exceeds the maximum number of "
                   "states");
        return 1;
    }

    state->next[to] = true;

    return 0;
}

/*
 * Check validity of the application state transition
 */
int is_valid_transition(u32 session_id, u32 from, u32 to) {
    struct bpf_map *inner_state_map;
    struct app_state *state;

    inner_state_map = bpf_map_lookup_elem(&state_map, &session_id);
    if (!inner_state_map) {
        bpf_printk("Error retrieving inner state map");
        return 0;
    }

    state = bpf_map_lookup_elem(inner_state_map, &from);
    if (!state) {
        bpf_printk("Error retrieving application state");
        return 0;
    }

    if (to >= MAX_STATES) {
        bpf_printk("Error state identifier exceeds the maximum number of "
                   "states");
        return 0;
    }

    return state->next[to];
}

enum task_type { NOT_TO_TRACE, EXISTING_TRACEE, NEW_TRACEE };

struct task_info {
    enum task_type type;
    struct task_struct *task;
    struct tracee_item *ids;
    struct session *session;
};

static int get_task_type_and_session(struct task_info *info) {
    u32 *session_id;

    // Determine current task type
    if (info->ids /* is tracee */) {
        info->type = EXISTING_TRACEE;
        session_id = &info->ids->session_id;
    } else if ((session_id = to_trace(info->task)) != NULL) {
        info->type = NEW_TRACEE;
    } else {
        info->type = NOT_TO_TRACE;
        return 0; // skip lookup of session info
    }

    // Lookup session information
    info->session = bpf_map_lookup_elem(&session_map, session_id);
    if (!info->session) {
        bpf_printk("Error looking up session information");
        return 1;
    }

    return 0;
}

static int get_task_info(struct task_info *info) {
    int err;

    info->task = bpf_get_current_task_btf();
    info->ids = bpf_task_storage_get(&tracee_map, info->task, NULL, 0);
    err = get_task_type_and_session(info);
    if (err) {
        return 1;
    }

    if (info->type == EXISTING_TRACEE && !info->session->is_active) {
        // Delete tracee and stack map information associated with an inactive
        // session to prevent inconsistent states
        // NOTE: This is relevant when tracing/enforcing existing processes
        // previously associated with another, now inactive, session
        bpf_task_storage_delete(&tracee_map, info->task);
        bpf_task_storage_delete(&stack_map, info->task);

        // We cannot assume the task is not to be traced by another active
        // session, so we re-evaluate its tracee status
        info->ids = NULL;
        err = get_task_type_and_session(info);
        if (err) {
            return 1;
        }
    }

    return 0;
}

/*
 * Based on the tracing/enforcement mode of operation register/validate the
 * application state transition
 */
static int register_and_validate_transition(struct task_info *info,
                                            u32 state_id, u32 next_state_id) {
    int err;
    struct session *session = info->session;

    if (session->is_tracing) {
        // Register the transition
        err = register_transition(session->id, state_id, next_state_id);
        if (err) {
            bpf_printk("Error registering application state transition");
            return 1;
        }
    } else /* enforcement */ {
        // Existing tracee performing an invalid transition leads to different
        // outcomes depending on multiple factors.

        // Invalid trasitions of new tracee (i.e., tracee added by this
        // function) can only be associated with processes that already exist
        // when tracing starts. So, we skip the validation of the current
        // transition since the source state is unknown and we assume it equal
        // to the root state.

        // Invalid transitions of existing tracees associated with processes
        // launched by the tracer or associated with a source state different
        // from the root state are considered critical errors, because the
        // source state is reliable. On the other hand, other processes might
        // have an inconsistent state stack, so we only warn the user.

        if (info->type == EXISTING_TRACEE &&
            !is_valid_transition(session->id, state_id, next_state_id)) {
            if (session->filter_type == TASK_FILTER_CHILD || state_id) {
                bpf_printk("Flow integrity violation: invalid transition from "
                           "%d to %d", state_id, next_state_id);
                bpf_send_signal_thread(SIGKILL);
                return 1;
            } else {
                // The root state might be set by a syscall
                bpf_printk("Flow integrity warning: invalid transition from 0 "
                           "to %d", next_state_id);
            }
        }
    }

    return 0;
}

static __always_inline void get_probe_session_and_state_ids(struct pt_regs *ctx,
                                                            u32 *session_id,
                                                            u32 *state_id) {
    u64 cookie = bpf_get_attach_cookie(ctx);
    *session_id = cookie >> 32;
    *state_id = (cookie & 0xFFFFFFFF);
}

/*
 * Generic trigger representing a one-way application state transition.
 *
 * By keeping track of the application state transitions we can then replicate
 * the expected behavior of seccomp. Specifically, we can enforce syscall
 * filters that go from broader to stricter never allowing to acquire privileges
 * by moving to the next filter
 */
SEC("uprobe.multi")
// SEC("uprobe")
int trigger_state_transition(struct pt_regs *ctx) {
    int err;
    struct task_info info;
    struct task_struct *task;
    struct tracee_item *ids, new_ids, *success;
    struct session *session;
    u32 probe_session_id, next_state_id;

    // Retrieve task information
    err = get_task_info(&info);
    if (err) {
        return 1;
    }

    // Skip non-tracee tasks
    if (info.type == NOT_TO_TRACE) {
        return 0;
    }

    task = info.task;
    ids = info.ids;
    session = info.session;

    get_probe_session_and_state_ids(ctx, &probe_session_id, &next_state_id);

    // Skip probe belonging to another session
    if (session->id != probe_session_id) {
        return 0;
    }

    if (info.type == EXISTING_TRACEE) {
#ifdef DEBUG
        bpf_printk("Transitioning application state from %d to %d",
                   ids->state_id, next_state_id);
#endif /* DEBUG */

        err = register_and_validate_transition(&info, ids->state_id,
                                               next_state_id);
        if (err) {
            return 1;
        }

        ids->state_id = next_state_id;
    } else if (info.type == NEW_TRACEE) {
#ifdef DEBUG
        bpf_printk("Initializing application state to %d", next_state_id);
#endif /* DEBUG */

        // Here we do not register nor validate the transition since we do not
        // know the tracee current state

        new_ids = (struct tracee_item){
            .session_id = session->id,
            .prev_session_id = INVALID_SESSION_ID,
            .state_id = next_state_id
        };

        success = add_seccomp_tracee(task, NULL, &new_ids);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }

    return 0;
}

/*
 * Push next state on top of the current task stack
 */
int push(struct session *session, struct task_struct *task, u32 *head,
         u32 state_id) {
    struct stack *stack = bpf_task_storage_get(&stack_map, task, NULL, 0);
    if (!stack) {
        bpf_printk("Error retrieving stack");
        return 1;
    }

    if (!head || *head >= MAX_STACK_DEPTH) {
        bpf_printk("Error reading application state from overfull stack");
        return 1;
    }

    if (stack->items[*head].state_id != state_id) {
        if (*head >= MAX_STACK_DEPTH - 1) {
            bpf_printk("Error inserting application state into the stack: the "
                       "stack is full");
            if (!session->is_tracing) {
                // This is probably too harsh, but it is better to kill the
                // process than to let it continue with an inconsistent state
                // stack
                bpf_send_signal_thread(SIGKILL);
            }
            return 1;
        }

        // Push new state on top of the stack
        stack->items[*head + 1] = (struct stack_item){
            .state_id = state_id,
            .count = 1
        };
        (*head)++;
    } else {
        // Increment the count of consecutive calls into the current state
        stack->items[*head].count++;
    }

    return 0;
}

/*
 * Peek state on top of the current task stack
 */
static struct stack_item *peek(struct task_struct *task, u32 head) {
    struct stack *stack;

    // Retrieve stack
    stack = bpf_task_storage_get(&stack_map, task, NULL, 0);
    if (!stack) {
        bpf_printk("Error retrieving stack");
        return NULL;
    }

    if (head >= MAX_STACK_DEPTH) {
        bpf_printk("Error reading application state from overfull stack");
        return NULL;
    }

    return &stack->items[head];
}

/*
 * Generic trigger activating a new application state associated with the scope
 * of the function.
 *
 * This allows us to generate and enforce tighter syscalls filters bound to
 * specific functions, but does not replicate the expected behavior of seccomp.
 * Indeed, on function exit, we go back to the previous filter
 */
SEC("uprobe.multi")
// SEC("uprobe")
int trigger_enter_state_transition(struct pt_regs *ctx) {
    int err;
    struct task_info info;
    struct task_struct *task;
    struct tracee_item *ids, new_ids;
    struct session *session;
    struct stack_item *item;
    u32 *head, state_id, probe_session_id, next_state_id;

    err = get_task_info(&info);
    if (err) {
        return 1;
    }

    // Skip non-tracee tasks
    if (info.type == NOT_TO_TRACE) {
        return 0;
    }

    task = info.task;
    ids = info.ids;
    session = info.session;

    get_probe_session_and_state_ids(ctx, &probe_session_id, &next_state_id);

    // Skip probe belonging to another session
    if (session->id != probe_session_id) {
        return 0;
    }

#ifdef DEBUG
    bpf_printk("Entering %d", next_state_id);
#endif /* DEBUG */

    // Identify the current stack head and state id of the tracee task
    if (info.type == EXISTING_TRACEE) {
        head = &ids->state_id;
        item = peek(task, *head);
        if (!item) {
            bpf_printk("Error peeking state on top of the stack");
            return 1;
        }

        state_id = item->state_id;
    } else if (info.type == NEW_TRACEE) {
        state_id = 0 /* root state */;

        new_ids = (struct tracee_item){
            .session_id = session->id,
            .prev_session_id = INVALID_SESSION_ID,
            .state_id = 0 /* head */
        };

        ids = add_stacking_tracee(task, NULL, &new_ids);
        if (!ids) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        head = &ids->state_id;
    }

    err = register_and_validate_transition(&info, state_id, next_state_id);
    if (err) {
        return 1;
    }

    // Push the next state on top of the stack
    err = push(session, task, head, next_state_id);
    if (err) {
        bpf_printk("Error pushing state on top of the stack");
        return 1;
    }

    return 0;
}

/*
 * Generic trigger exiting the application state associated with the scope of
 * the function.
 *
 * This allows us to generate and enforce tighter syscalls filters bound to
 * specific functions, but does not replicate the expected behavior of seccomp.
 * Indeed, on function exit, we go back to the previous filter
 */
SEC("uretprobe.multi")
// SEC("uretprobe")
int trigger_exit_state_transition(struct pt_regs *ctx) {
    int err;
    struct task_info info;
    struct task_struct *task;
    struct tracee_item *ids, new_ids, *success;
    struct session *session;
    struct stack_item *item;
    u32 probe_session_id, probe_state_id;
    u32 *head, state_id, *count, next_state_id;
    u32 future_head, future_count;

    err = get_task_info(&info);
    if (err) {
        return 1;
    }

    // Skip non-tracee tasks
    if (info.type == NOT_TO_TRACE) {
        return 0;
    }

    task = info.task;
    ids = info.ids;
    session = info.session;

    get_probe_session_and_state_ids(ctx, &probe_session_id, &probe_state_id);

    // Skip probe belonging to another session
    if (session->id != probe_session_id) {
        return 0;
    }

    if (info.type == EXISTING_TRACEE) {
        head = &ids->state_id;

        item = peek(task, *head);
        if (!item) {
            bpf_printk("Error peeking state on top of the stack");
            return 1;
        }

        state_id = item->state_id;
        count = &item->count;

        if (state_id == 0 /* root state */) {
            if (session->filter_type == TASK_FILTER_CHILD) {
                // When tracing a child process the application state stack is
                // complete. So, popping the root state is a critical error
                bpf_printk("Flow integrity error: exiting root state");
                if (!session->is_tracing) {
                    bpf_send_signal_thread(SIGKILL);
                }
                return 1;
            } else {
                // When tracing an existing process, we cannot make assumptions
                // on the correctness of our application state stack. So, we
                // only warn the user
                bpf_printk("Flow integrity warning: exiting unexpected "
                           "application state %d (assume going back to 0)",
                           probe_state_id);
                return 0;
            }
        }

        if (state_id && state_id != probe_state_id) {
            bpf_printk("Flow integrity error: application state mismatch");
            if (!session->is_tracing) {
                bpf_send_signal_thread(SIGKILL);
            }
            return 1;
        }

        future_count = *count;
        future_head = *head;

        // Decrement the count of consecutive calls into the current state
        // If the count reaches 0, we simulate popping the state from the stack
        // and peeking the new state on top of the stack
        future_count--;
        if (!future_count) {
            future_head--;

            item = peek(task, future_head);
            if (!item) {
                bpf_printk("Error peeking state on top of the stack");
                return 1;
            }
        }

        next_state_id = item->state_id;

        err = register_and_validate_transition(&info, state_id, next_state_id);
        if (err) {
            return 1;
        }

        // If and only if flow integrity checks are passed, we apply changes to
        // the stack
        *count = future_count;
        *head = future_head;

#ifdef DEBUG
        bpf_printk("Exiting %d (going back to %d)", state_id, next_state_id);
#endif /* DEBUG */
    } else if (info.type == NEW_TRACEE) {
        new_ids = (struct tracee_item){
            .session_id = session->id,
            .prev_session_id = INVALID_SESSION_ID,
            .state_id = 0 /* head */
        };

        success = add_stacking_tracee(task, NULL, &new_ids);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        // Here we do not register nor validate the transition since we do not
        // know the current application state stack of the tracee

        bpf_printk("Flow integrity warning: exiting unexpected application "
                   "state %d (assume going back to 0)", probe_state_id);
    }

    return 0;
}

static __always_inline u8 *get_current_syscall_bitmap(struct task_info *info) {
    int err;
    struct task_struct *task;
    struct tracee_item *ids, new_ids, *success;
    struct session *session;
    struct stack_item *item;
    u32 *state_id = NULL, *head, root_state_id = 0;
    struct bpf_map *inner_state_map;
    struct app_state *state;

    task = info->task;
    ids = info->ids;
    session = info->session;

    // Retrieve current application state id
    if (info->type == EXISTING_TRACEE) {
        if (!session->is_stacking) {
            state_id = &ids->state_id;
        } else {
            head = &ids->state_id;
            if (head) {
                item = peek(task, *head);
                if (item) {
                    state_id = &item->state_id;
                }
            }
        }

        if (!state_id) {
            bpf_printk("Error retrieving state id of existing tracee");
            return NULL;
        }
    } else if (info->type == NEW_TRACEE) {
        new_ids = (struct tracee_item){
            .session_id = session->id,
            .prev_session_id = INVALID_SESSION_ID,
            .state_id = root_state_id
        };

        success = add_tracee(session, task, NULL, &new_ids);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return NULL;
        }

        state_id = &root_state_id;
    }

    inner_state_map = bpf_map_lookup_elem(&state_map, &session->id);
    if (!inner_state_map) {
        bpf_printk("Error retrieving inner state map");
        return NULL;
    }

    state = bpf_map_lookup_elem(inner_state_map, state_id);
    if (!state) {
        bpf_printk("Error retrieving application state");
        return NULL;
    }

    return state->syscalls;
}

/*
 * Monitor system call invocation to generate and enforce syscall filters.
 *
 * When possible we prefer to use the syscall entry tracepoint instead of
 * kprobes attached to error injection functions because it delivers better
 * performance.
 *
 * With the syscomb standalone client, we attach this program to the syscall
 * entry tracepoint when generating the filters, and when enforcing them with
 * the log action.
 *
 * With the syscomb client and server, we attach this program when the server is
 * configured to have no support for error injection actions (i.e.,
 * kill-process, kill-thread, and errno). Indeed, for technical reasons, if we
 * want to support them we are forced to use kprobes attached to error injection
 * functions.
 */
SEC("tp_btf/sys_enter")
void BPF_PROG(monitor_syscall_event, struct pt_regs *regs, long syscall_id) {
    int err;
    struct task_info info;
    u8 *syscalls;
    struct task_struct *task;
    struct session *session;

    err = get_task_info(&info);
    if (err || info.type == NOT_TO_TRACE /* skip non-tracee tasks */) {
        return;
    }

    task = info.task;
    session = info.session;

    syscalls = get_current_syscall_bitmap(&info);
    if (!syscalls) {
        return;
    }

    // This is what seccomp does to distinguish 32-bit syscalls belonging to
    // the i386 ABI from syscalls belonging to the x86_64 and x32 ABIs
    // (see: arch/x86/include/asm/syscall.h#L167)
    if (task->thread_info.status & TS_COMPAT) {
        // i386 ABI
        bpf_printk("Syscalls belonging to the i386 architecture are not "
                   "supported");
        return;
    }

    // x86_64 or x32 ABI
    if (syscall_id < 0 || syscall_id >= NOF_SYSCALLS) {
        bpf_printk("Error invalid syscall number: %ld", syscall_id);
    } else {
        if (session->is_tracing) {
            // TODO: Investigate why the clang build process crashes when using
            // __sync_fetch_and_or(&syscalls[syscall_id], true);
            syscalls[syscall_id] = true;
        } else if (!syscalls[syscall_id]) {
            bpf_printk("Syscall filter violation: syscall %d", syscall_id);
        }
    }
}

/*
 * Apply the enforcement action according to the current configuration
 *
 * We always execute the override return function to ensure the code of
 * the system call is never being executed
 * (see
 * https://www.elastic.co/security-labs/signaling-from-within-how-ebpf-interacts-with-signals)
 */
static __always_inline void apply_enforce_action(struct pt_regs *ctx,
                                                 struct session *session) {
    switch (session->action) {
    case ACTION_LOG:
        return; // do not override return
    case ACTION_KILL_PROCESS:
        // NOTE: Despite what the eBPF documentation says, the
        // SIGKILL signal sent with this helper kills all the
        // threads of the process (see kernel/signal.c#L963)
        bpf_send_signal(SIGKILL);
        break;
    case ACTION_KILL_THREAD:
        bpf_send_signal_thread(SIGKILL);
        break;
    case ACTION_ERRNO:
        break; // fallthrough to override return
    }

    bpf_override_return(ctx, -session->error_code);
}

/*
 * Handle system call invocation to generate and enforce syscall filters.
 *
 * While slower than the syscall entry tracepoint, using kprobes attached to
 * error injection functions allows us to support all tracing and enforcement
 * configurations.
 *
 * With the syscomb standalone client, we attach this program to error injection
 * functions when enforcing syscall filters with actions that must prevent the
 * execution of the syscall code (i.e., kill-process, kill-thread, and errno
 * actions).
 *
 * With the syscomb client and server, we attach this program when the server is
 * configured to have support for error injection actions (i.e., kill-process,
 * kill-thread, and errno).
 */
SEC("kprobe.multi")
int handle_syscall_event(struct pt_regs *ctx) {
    int err = 0;
    struct task_info info;
    struct task_struct *task;
    struct session *session;
    u8 *syscalls = NULL;
    u64 syscall_id;

    err = get_task_info(&info);
    if (err || info.type == NOT_TO_TRACE /* skip non-tracee tasks */) {
        return err;
    }

    task = info.task;
    session = info.session;

    syscalls = get_current_syscall_bitmap(&info);
    if (!syscalls) {
        return 1;
    }

    syscall_id = bpf_get_attach_cookie(ctx);

    // This is what seccomp does to distinguish 32-bit syscalls belonging to
    // the i386 ABI from syscalls belonging to the x86_64 and x32 ABIs
    // (see: arch/x86/include/asm/syscall.h#L167)
    if (task->thread_info.status & TS_COMPAT) {
        // i386 ABI
        bpf_printk("Syscalls belonging to the i386 architecture are not "
                   "allowed");
        if (!session->is_tracing)
            apply_enforce_action(ctx, session);
        return 0;
    }

    // x86_64 or x32 ABI

    if (syscall_id >= NOF_SYSCALLS) {
        bpf_printk("Error during syscall filter evaluation: invalid syscall "
                   "number: %ld", syscall_id);
        if (!session->is_tracing)
            apply_enforce_action(ctx, session);
        return 1;
    }

    if (session->is_tracing) {
        // TODO: Investigate why the clang build process crashes when using
        // __sync_fetch_and_or(&syscalls[syscall_id], true);
        syscalls[syscall_id] = true;
    } else if (!syscalls[syscall_id]) {
        bpf_printk("Syscall filter violation: syscall %d", syscall_id);
        if (!session->is_tracing)
            apply_enforce_action(ctx, session);
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
