/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "syssnoop.h"

const volatile bool targ_failed = false;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} rb SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_exit")
int tracepoint__syscalls__sys_exit(struct trace_event_raw_sys_exit *ctx) {
	struct event *event;
	long syscall_id = ctx->id;
	uintptr_t stack[3];
	int ret = ctx->ret;

	event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
	if (!event)
		return 0;

	/* event data */
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->uid = bpf_get_current_uid_gid();
	bpf_get_current_comm(&event->comm, sizeof(event->comm));
	event->syscall_id = syscall_id;
	event->ret = ret;
	bpf_get_stack(ctx, &stack, sizeof(stack), BPF_F_USER_STACK);

	/* Skip the first address that is usually the syscall it-self */
	event->callers[0] = stack[1];
	event->callers[1] = stack[2];

	/* emit event */
	bpf_ringbuf_submit(event, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
