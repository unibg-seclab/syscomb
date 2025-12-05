/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __BSS_H
#define __BSS_H

/*
 * Keep non-constant eBPF global variables relevant for the correct functioning
 * of the tracing and enforcement
*/
struct bss {
	/*
	* Identifier of the child process to trace
	*/
	uint64_t target_task_id;

	/*
	* These are used to determine when to stop tracing
	* If we have attached the tracer to the target task and there are no
	* tracee tasks left, we can stop tracing
	*/
	bool is_attached;
	char __pad0[7];
	uint64_t tracee_task_count;
};

#endif /* __BSS_H */
