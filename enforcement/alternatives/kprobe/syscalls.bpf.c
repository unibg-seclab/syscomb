/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "syscalls.h"

/* From include/uapi/asm-generic/errno-base.h */
#define	EPERM		 1	/* Operation not permitted */

/* From include/uapi/asm-generic/signal.h */
#define SIGKILL		 9

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;
const volatile uid_t targ_uid = 0;
const volatile bool wait_comm_init = 0;
const volatile __u32 zero = 0;

__u64 target_task_id = 0;
bool enable_comm_tracing = false;

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, (BPF_F_NO_PREALLOC));
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 0);
} task_to_syscall_filter_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u8[NOF_SYSCALLS]);
	__uint(max_entries, 1 /* placeholder */);
} syscall_filters_map SEC(".maps");

/*
 * Get PID of the child process
*/
SEC("uprobe//proc/self/exe:attach_tracer")
void BPF_UPROBE(attach_tracer) {
	target_task_id = bpf_get_current_pid_tgid();
}

/*
 * Enable tracing after the execution of execve for the child process finishes
 * successfully
*/
int do_sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
	__u64 task_id;
	void *success;

	if (wait_comm_init && target_task_id) {
		task_id = bpf_get_current_pid_tgid();
		if (target_task_id == task_id && !ctx->ret) {
			enable_comm_tracing = true;
			// Mark current task as subject to the syscall filter
			struct task_struct *task = bpf_get_current_task_btf();
			success = bpf_task_storage_get(&task_to_syscall_filter_map, task,
										   (void *) &zero,
										   BPF_LOCAL_STORAGE_GET_F_CREATE);
			if (!success) {
				bpf_printk("Error marking task as subject to the syscall filtering");
			}
		}
	}
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int tracepoint__syscalls__sys_exit_execve(struct trace_event_raw_sys_exit *ctx) {
	return do_sys_exit_execve(ctx);
}

SEC("tracepoint/syscalls/sys_exit_execveat")
int tracepoint__syscalls__sys_exit_execveat(struct trace_event_raw_sys_exit *ctx) {
	return do_sys_exit_execve(ctx);
}

/*
 * Inherit tracee status from the parent task
*/
SEC("tp_btf/sched_process_fork")
void BPF_PROG(tracepoint__sched__sched_process_fork, struct task_struct *parent,
              struct task_struct *child) {
	void *is_tracee;
	__u64 parent_id, child_id;
	void *success;
	
	is_tracee = bpf_task_storage_get(&task_to_syscall_filter_map, parent, NULL, 0);
    if (is_tracee) {
		success = bpf_task_storage_get(&task_to_syscall_filter_map, child,
									   (void *) &zero,
									   BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!success) {
			bpf_printk("Error marking task as subject to the syscall filtering");
		}
	}
}

/*
 * Disable tracing of the current task. It is used on process exit to free
 * any tracing configuration associated with the pid of the process.
 */
SEC("tp_btf/sched_process_exit")
void BPF_PROG(tracepoint__sched__sched_process_exit, struct task_struct *task) {
	__u32 *idx = bpf_task_storage_get(&task_to_syscall_filter_map, task, NULL, 0);
	if (idx) {
		long err = bpf_task_storage_delete(&task_to_syscall_filter_map, task);
		if (err) {
			bpf_printk("Error removing task from the task set subject to the syscall filter");
		}
	}
}

static __always_inline bool valid_uid(uid_t uid) {
	return uid != INVALID_UID;
}

static __always_inline bool to_trace(__u64 task_id) {
	__u32 tgid, pid, uid;
	/* use kernel terminology here for tgid/pid: */
	tgid = task_id >> 32;
	pid = task_id;

	/* filters */
	// if (wait_comm_init && (!target_task_id || target_task_id != task_id ||
	// 		!enable_comm_tracing))
	// 	return false;
	if (targ_tgid && targ_tgid != tgid)
		return false;
	if (targ_pid && targ_pid != pid)
		return false;
	if (valid_uid(targ_uid)) {
		uid = (__u32)bpf_get_current_uid_gid();
		if (targ_uid != uid) {
			return false;
		}
	}
	return true;
}

static __always_inline int get_current_syscall_bitmap(__u8** syscalls) {
	struct task_struct *task = bpf_get_current_task_btf();
	__u32 *idx = bpf_task_storage_get(&task_to_syscall_filter_map, task, NULL, 0);
	if (idx) {
		*syscalls = bpf_map_lookup_elem(&syscall_filters_map, idx);
		if (*syscalls) {
			return 0;
		}
	}

	__u64 task_id = bpf_get_current_pid_tgid();
	if (to_trace(task_id)) {
		void *success = bpf_task_storage_get(&task_to_syscall_filter_map, task,
											 (void *) &zero,
									   		 BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (!success) {
			bpf_printk("Error marking task as subject to the syscall filtering");
		}
		idx = bpf_task_storage_get(&task_to_syscall_filter_map, task, NULL, 0);
		if (idx) {
			*syscalls = bpf_map_lookup_elem(&syscall_filters_map, idx);	
		}
		return 0;
	}

	return 0;
}

// // getpid: ~218ns
// SEC("tp_btf/sys_enter")
// void BPF_PROG(tracepoint__syscalls__sys_enter, struct pt_regs *regs,
// 			 long syscall_id) {
// 	__u8 *syscalls;
// 	int err = get_current_syscall_bitmap(&syscalls);
// 	if (err) {
// 		return;
// 	}

// 	if (syscalls) {
// 		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
// 			// bpf_override_return(regs, -EPERM); /* only available in kprobes */
// 			bpf_send_signal_thread(SIGKILL);
// 		}
// 	}
// }

// // getpid: ~218ns
// SEC("raw_tracepoint/sys_enter")
// void raw_tracepoint__syscalls__sys_enter(struct bpf_raw_tracepoint_args *ctx) {
// 	__u8 *syscalls;
// 	int err = get_current_syscall_bitmap(&syscalls);
// 	if (err) {
// 		return;
// 	}

// 	if (syscalls) {
// 		long syscall_id = ctx->args[1];
// 		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
// 			// bpf_override_return(regs, -EPERM); /* only available in kprobes */
// 			bpf_send_signal_thread(SIGKILL);
// 		}
// 	}
// }

// // getpid: ~267ns
// SEC("tracepoint/raw_syscalls/sys_enter")
// void tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx) {
// 	__u8 *syscalls;
// 	int err = get_current_syscall_bitmap(&syscalls);
// 	if (err) {
// 		return;
// 	}

// 	if (syscalls) {
// 		long syscall_id = ctx->id;
// 		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
// 			// bpf_override_return(regs, -EPERM); /* only available in kprobes */
// 			bpf_send_signal_thread(SIGKILL);
// 		}
// 	}
// }

// getpid: ~278ns
SEC("ksyscall/getpid")
void kprobe__syscalls__getpid(struct pt_regs *regs) {
	__u8 *syscalls;
	int err = get_current_syscall_bitmap(&syscalls);
	if (err) {
		return;
	}

	long syscall_id = 39;
	if (syscalls) {
		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
			bpf_override_return(regs, -EPERM); /* only available in kprobes */
		}
	}
}

// // getpid: ~278ns
// SEC("kprobe/__x64_sys_getpid")
// void kprobe__syscalls__getpid(struct pt_regs *regs) {
// 	__u8 *syscalls;
// 	int err = get_current_syscall_bitmap(&syscalls);
// 	if (err) {
// 		return;
// 	}

// 	long syscall_id = 39;
// 	if (syscalls) {
// 		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
// 			bpf_override_return(regs, -EPERM); /* only available in kprobes */
// 		}
// 	}
// }

// // ERROR: failed to find kernel BTF type ID of '__x64_sys_getpid'
// // MOTIVATION: the function is inline and fentry only works on actual
// // function entries
// // NOTE: while this would improve performance we would not be able to use
// // bpf_override_return anyway
// SEC("fentry/__x64_sys_getpid")
// void fentry__syscalls__getpid() {
// 	__u8 *syscalls;
// 	int err = get_current_syscall_bitmap(&syscalls);
// 	if (err) {
// 		return;
// 	}

// 	long syscall_id = 39;
// 	if (syscalls) {
// 		if (syscall_id >= 0 && syscall_id < NOF_SYSCALLS && !syscalls[syscall_id]) {
// 			// bpf_override_return(regs, -EPERM); /* only available in kprobes */
// 			bpf_send_signal_thread(SIGKILL);
// 		}
// 	}
// }

char LICENSE[] SEC("license") = "GPL";
