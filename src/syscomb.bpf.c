/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "bss.h"
#include "config.h"
#include "policy.h"

/* From include/uapi/asm-generic/signal.h */
#define SIGKILL 9

/* From arch/x86/include/asm/thread_info.h */
#define TS_COMPAT 0x0002 /* 32bit syscall active (64BIT) */

/* Execution mode: tracing vs enforcement, phases vs stacking */
const volatile bool is_tracing = true;
const volatile bool is_stacking = false;

/* Filtering criteria */
const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;
const volatile uid_t targ_uid = INVALID_UID;
const volatile bool is_child_process = false;

/* Enforcement action and relative error code */
const volatile int action = 0;
const volatile int error_code = 0;

/*
 * By deault libbpf loads non-constant eBPF global variables into a bss map that
 * is memory mappable and writable by user-space. This allows any process with
 * access to the file descriptor of the map to update critical variables such as
 * the tracee task count, effectively disabling the tracing and enforcement.
 * To prevent this security issue, we define a custom bss section that is not
 * memory mappable.
*/
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct bss);
    __uint(max_entries, 1);
} secure_bss_map SEC(".maps");

/*
 * Keep track of the tasks to trace.
 * Depending on the mode of operation, the value corresponds to:
 * - a reference to the syscall profile (i.e., an identifier of the current
 *   application state) for seccomp mode
 * - the head of the syscall profile stack for stacking mode
*/
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, (BPF_F_NO_PREALLOC));
    __type(key, int);
    __type(value, u32);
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
*/
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, struct app_state);
    __uint(max_entries, 0 /* placeholder */);
} state_map SEC(".maps");

/*
 * Add task to the tracee task set (seccomp mode)
*/
static u32 *add_seccomp_tracee(struct task_struct *task, u32 *state_id) {
    u32 root_state_id = 0;

    if (!state_id) {
        state_id = &root_state_id;
    }

    return bpf_task_storage_get(&tracee_map, task, state_id,
                                BPF_LOCAL_STORAGE_GET_F_CREATE);
}

/*
 * Add task to the tracee task set (stacking mode)
*/
static u32 *add_stacking_tracee(struct task_struct *task,
                                struct task_struct *parent) {
    u32 zero = 0;
    u32 *stack_head, *parent_stack_head;
    struct stack *stack, *parent_stack;

    if (!parent) {
        // New tracee
        // Init stack with root state
        stack_head = bpf_task_storage_get(&tracee_map, task, &zero,
                                          BPF_LOCAL_STORAGE_GET_F_CREATE);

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
    parent_stack_head = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    parent_stack = bpf_task_storage_get(&stack_map, parent, NULL, 0);
    if (!parent_stack || parent_stack_head) {
        return NULL;
    }

    // Copy parent stack
    stack_head = bpf_task_storage_get(&tracee_map, task,
                                      parent_stack_head,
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
static u32 *add_tracee(struct task_struct *task, struct task_struct *parent,
                       u32 *state_id) {
    u32 *ret = NULL;
    struct bss *bss;
    u32 zero = 0;

    if (!is_stacking) {
        ret = add_seccomp_tracee(task, state_id);
    } else {
        ret = add_stacking_tracee(task, parent);
    }

    if (ret) {
        // Lookup global variables
        bss = bpf_map_lookup_elem(&secure_bss_map, &zero);
        if (!bss) {
            bpf_printk("Error looking up global variables");
            return NULL;
        }

        bss->is_attached = true;
        __sync_fetch_and_add(&bss->tracee_task_count, 1);
    }

    return ret;
}

/*
 * Enable tracing at the entry point of the child process
*/
SEC("uprobe")
int enable_child_process_tracing() {
    struct bss *bss;
    u32 zero = 0;
    struct task_struct *task;
    u64 task_id;
    u32 *success;

    // Lookup global variables
    bss = bpf_map_lookup_elem(&secure_bss_map, &zero);
    if (!bss) {
        bpf_printk("Error looking up global variables");
        return 1;
    }

    if (bss->target_task_id) {
        task = bpf_get_current_task_btf();
        task_id = ((u64)task->tgid << 32) + task->pid;
        if (bss->target_task_id == task_id) {
            // Mark current task as a tracee
            success = add_tracee(task, NULL, NULL);
            if (!success) {
                bpf_printk("Error adding task to the tracee task set");
                return 1;
            }

            // Clean target task to avoid tracing other tasks with the same
            // task identifier when the tracee exits (very unlikely, but still
            // possible)
            bss->target_task_id = 0;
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
    u32 *num /* state id / stack head */, *success;

    num = bpf_task_storage_get(&tracee_map, parent, NULL, 0);
    if (num /* is tracee */) {
        success = add_tracee(child, parent, num);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }
    }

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
    u32 *state_id;
    struct bss *bss;
    u32 zero = 0;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        // Lookup global variables
        bss = bpf_map_lookup_elem(&secure_bss_map, &zero);
        if (!bss) {
            bpf_printk("Error looking up global variables");
            return 1;
        }

        __sync_fetch_and_add(&bss->tracee_task_count, -1);
    }

    return 0;
}

static __always_inline bool valid_uid(uid_t uid) {
    return uid != INVALID_UID;
}

static bool to_trace(pid_t pid, pid_t tgid) {
    uid_t uid;

    /* filters */
    if (is_child_process)
        // When running the tracee as a child process we activate tracing
        // after the successful execution of execve
        return false;
    if (targ_tgid && targ_tgid != tgid)
        return false;
    if (targ_pid && targ_pid != pid)
        return false;
    if (valid_uid(targ_uid)) {
        uid = (uid_t)bpf_get_current_uid_gid();
        if (targ_uid != uid) {
            return false;
        }
    }
    return true;
}

/*
 * Keep track of the transition between application states
*/
static int register_transition(u32 from, u32 to) {
    struct app_state *state;

    state = bpf_map_lookup_elem(&state_map, &from);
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
static int is_valid_transition(u32 from, u32 to) {
    struct app_state *state;

    state = bpf_map_lookup_elem(&state_map, &from);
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
    struct task_struct *task = bpf_get_current_task_btf();
    u32 *state_id, next_state_id, *success;
    int err;

    state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (state_id /* is tracee */) {
        next_state_id = bpf_get_attach_cookie(ctx) + 1 /* root state */;

#ifdef DEBUG
        bpf_printk("Transitioning application state from %d to %d",
                    *state_id, next_state_id);
#endif /* DEBUG */

        if (is_tracing) {
            err = register_transition(*state_id, next_state_id);
            if (err) {
                bpf_printk("Error registering application state transition");
                return 1;
            }
        } else {
            if (!is_valid_transition(*state_id, next_state_id)) {
                if (is_child_process || *state_id /* not root state */) {
                    bpf_printk("Flow integrity violation: invalid transition "
                               "from %d to %d", *state_id, next_state_id);
                    bpf_send_signal_thread(SIGKILL);
                    return 1;
                } else {
                    bpf_printk("Flow integrity warning: invalid transition "
                               "from 0 to %d", next_state_id);
                }
            }
        }

        *state_id = next_state_id;

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        next_state_id = bpf_get_attach_cookie(ctx) + 1;
        success = add_seccomp_tracee(task, &next_state_id);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

#ifdef DEBUG
        bpf_printk("Initializing application state to %d", next_state_id);
#endif /* DEBUG */

        return 0;
    }

    return 0;
}


/*
 * Push next state on top of the current task stack
*/
static int push(struct task_struct *task, u32 *head, u32 state_id) {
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
            if (!is_tracing) {
                // This is probably too harsh, but it is better to kill the process
                // than to let it continue with an inconsistent state stack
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
    struct task_struct *task = bpf_get_current_task_btf();
    struct stack_item *item;
    u32 *head, state_id, next_state_id;
    int err;

    head = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (head /* is tracee */) {
        item = peek(task, *head);
        if (!item) {
            bpf_printk("Error peeking state on top of the stack");
            return 1;
        }

        state_id = item->state_id;
        next_state_id = bpf_get_attach_cookie(ctx) + 1 /* root state */;

        if (is_tracing) {
            err = register_transition(state_id, next_state_id);
            if (err) {
                bpf_printk("Error registering application state transition");
                return 1;
            }
        } else {
            if (!is_valid_transition(state_id, next_state_id)) {
                if (is_child_process || state_id /* not root state */) {
                    bpf_printk("Flow integrity violation: invalid transition "
                               "from %d to %d", state_id, next_state_id);
                    bpf_send_signal_thread(SIGKILL);
                    return 1;
                } else {
                    bpf_printk("Flow integrity warning: invalid transition "
                               "from 0 to %d", next_state_id);
                }
            }
        }

        err = push(task, head, next_state_id);
        if (err) {
            bpf_printk("Error pushing state on top of the stack");
            return 1;
        }

#ifdef DEBUG
        bpf_printk("Entering %d", next_state_id);
#endif /* DEBUG */

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        // Init application state to the root state
        head = add_stacking_tracee(task, NULL);
        if (!head) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        next_state_id = bpf_get_attach_cookie(ctx) + 1 /* root state */;

        if (is_tracing) {
            err = register_transition(0 /* root state */, next_state_id);
            if (err) {
                bpf_printk("Error registering application state transition");
                return 1;
            }
        }

        // NOTE: Since the source state is unknown and we assume it equal to the
        // root state, we skip the validation of the current transition

        err = push(task, head, next_state_id);
        if (err) {
            bpf_printk("Error pushing state on top of the stack");
            return 1;
        }

#ifdef DEBUG
        bpf_printk("Entering %d", next_state_id);
#endif /* DEBUG */

        return 0;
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
    struct task_struct *task = bpf_get_current_task_btf();
    struct stack_item *item;
    u32 *head, state_id, next_state_id, *success;
    int err;

    head = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    if (head /* is tracee */) {
        item = peek(task, *head);
        if (!item) {
            bpf_printk("Error peeking state on top of the stack");
            return 1;
        }

        state_id = item->state_id;

        if (state_id == 0 /* root state */) {
            if (is_child_process) {
                // When tracing a child process the application state stack is
                // complete. So, popping the root state is a critical error
                bpf_printk("Flow integrity error: exiting root state");
                if (!is_tracing) {
                    bpf_send_signal_thread(SIGKILL);
                }
                return 1;
            } else {
                // When tracing an existing process, we cannot make assumptions
                // on the correctness of our application state stack. So, we
                // only warn the user
                bpf_printk("Flow integrity warning: exiting unexpected "
                           "application state %d (assume going back to 0)",
                           bpf_get_attach_cookie(ctx) + 1);
                return 0;
            }
        }

        if (state_id && state_id != bpf_get_attach_cookie(ctx) + 1) {
            bpf_printk("Flow integrity error: application state mismatch");
            if (!is_tracing) {
                bpf_send_signal_thread(SIGKILL);
            }
            return 1;
        }

        // If and only if flow integrity checks are passed, we make changes to
        // the stack

        // Decrement the count of consecutive calls into the current state
        // If the count reaches 0, we pop the state from the stack
        item->count--;
        if (!item->count) {
            (*head)--;
        }

        item = peek(task, *head);
        if (!item) {
            bpf_printk("Error peeking state on top of the stack");
            return 1;
        }

        next_state_id = item->state_id;

        if (is_tracing) {
            err = register_transition(state_id, next_state_id);
            if (err) {
                bpf_printk("Error registering application state transition");
                return 1;
            }
        } else {
            if (!is_valid_transition(state_id, next_state_id)) {
                if (is_child_process || next_state_id /* not root state */) {
                    bpf_printk("Flow integrity violation: invalid transition from "
                            "%d to %d", state_id, next_state_id);
                    bpf_send_signal_thread(SIGKILL);
                    return 1;
                } else {
                    bpf_printk("Flow integrity warning: invalid transition from %d "
                            "to 0", state_id);
                }
            }
        }

#ifdef DEBUG
        bpf_printk("Exiting %d (going back to %d)", state_id, next_state_id);
#endif /* DEBUG */

        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        success = add_stacking_tracee(task, NULL);
        if (!success) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        bpf_printk("Flow integrity warning: exiting unexpected application "
                   "state %d (assume going back to 0)",
                   bpf_get_attach_cookie(ctx) + 1);

        if (is_tracing) {
            err = register_transition(bpf_get_attach_cookie(ctx) + 1, 0);
            if (err) {
                bpf_printk("Error registering application state transition");
                return 1;
            }
        }

        // NOTE: Since the target state is unknown and we assume it equal to the
        // root state, we skip the validation of the current transition

        return 0;
    }

    return 0;
}

static __always_inline int get_current_syscall_bitmap(u8** syscalls) {
    struct task_struct *task = bpf_get_current_task_btf();
    struct stack_item *item;
    u32 *state_id = NULL, *head, *success, root_state_id = 0;
    struct app_state *state;

    if (!is_stacking) {
        // Get application state from the tracee map
        state_id = bpf_task_storage_get(&tracee_map, task, NULL, 0);
    } else {
        head = bpf_task_storage_get(&tracee_map, task, NULL, 0);
        if (head) {
            // Get application state from the top of the stack
            item = peek(task, *head);
            state_id = item ? &item->state_id : NULL;
        }
    }

    if (state_id /* is tracee */) {
        state = bpf_map_lookup_elem(&state_map, state_id);
        if (!state) {
            bpf_printk("Error retrieving application state");
            return 1;
        }

        *syscalls = state->syscalls;
        return 0;
    }

    if (to_trace(task->pid, task->tgid)) {
        success = add_tracee(task, NULL, NULL);
        state = bpf_map_lookup_elem(&state_map, &root_state_id);
        if (!success || !state) {
            bpf_printk("Error adding task to the tracee task set");
            return 1;
        }

        *syscalls = state->syscalls;
        return 0;
    }

    return 0;
}

/*
 * Monitor system call invocation to generate and enforce syscall filters.
 *
 * We attach this program to the syscall entry tracepoint only when generating
 * the filters, and when enforcing them with the log action.
*/
SEC("tp_btf/sys_enter")
void BPF_PROG(monitor_syscall_event, struct pt_regs *regs, long syscall_id) {
    u8 *syscalls;
    int err;
    struct task_struct *task;

    err = get_current_syscall_bitmap(&syscalls);
    if (err || !syscalls /* non-tracee tasks */) {
        return;
    }

    // Tracee task

    // This is what seccomp does to distinguish 32-bit syscalls belonging to
    // the i386 ABI from syscalls belonging to the x86_64 and x32 ABIs
    // (see: arch/x86/include/asm/syscall.h#L167)
    task = bpf_get_current_task_btf();
    if (task->thread_info.status & TS_COMPAT) {
        // i386 ABI
        bpf_printk("Syscalls belonging to the i386 architecture are not "
                   "supported");
        return;
    }

    // x86_64 or x32 ABI
    if (syscall_id >= NOF_SYSCALLS) {
        bpf_printk("Error invalid syscall number: %ld", syscall_id);
    } else if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS) {
        if (is_tracing) {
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
 * (see https://www.elastic.co/security-labs/signaling-from-within-how-ebpf-interacts-with-signals)
*/
static __always_inline void apply_enforce_action(struct pt_regs *ctx) {
    switch (action) {
    case KILL_PROCESS:
        // NOTE: Despite what the eBPF documentation says, the
        // SIGKILL signal sent with this helper kills all the
        // threads of the process (see kernel/signal.c#L963)
        bpf_send_signal(SIGKILL);
        break;
    case KILL_THREAD:
        bpf_send_signal_thread(SIGKILL);
        break;
    }

    bpf_override_return(ctx, -error_code);
}

/*
 * Enforce syscall filters with kill-process, kill-thread, and errno actions.
 *
 * We attach this program to error injection functions only when necessary
 * (i.e., when enforcing syscall filters with actions that must prevent the
 * execution of the syscall code).
*/
SEC("kprobe.multi")
int override_syscall_filter(struct pt_regs *ctx) {
    u8 *syscalls = NULL;
    int err;
    u64 syscall_id;
    struct task_struct *task;

    err = get_current_syscall_bitmap(&syscalls);
    if (err) {
        return 1;
    }

    // Ignore non-tracee tasks
    if (!syscalls) {
        return 0;
    }

    // Tracee task

    syscall_id = bpf_get_attach_cookie(ctx);

    // This is what seccomp does to distinguish 32-bit syscalls belonging to
    // the i386 ABI from syscalls belonging to the x86_64 and x32 ABIs
    // (see: arch/x86/include/asm/syscall.h#L167)
    task = bpf_get_current_task_btf();
    if (task->thread_info.status & TS_COMPAT) {
        // i386 ABI
        bpf_printk("Syscalls belonging to the i386 architecture are not "
                   "allowed");
        apply_enforce_action(ctx);
        return 0;
    }
    
    // x86_64 or x32 ABI

    if (syscall_id >= NOF_SYSCALLS) {
        bpf_printk("Error during syscall filter evaluation: invalid syscall "
                   "number: %ld", syscall_id);
        apply_enforce_action(ctx);
        return 1;
    }

    if (!syscalls[syscall_id]) {
        bpf_printk("Syscall filter violation: syscall %d", syscall_id);
        apply_enforce_action(ctx);
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
