/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SESSION_H
#define __SESSION_H

#include "policy.h"

/*
 * Information about the tracing/enforcement session with no filtering
 */
struct no_filter_session {
    bool is_active;      // Marks whether there is an active no-filter session
    uint32_t session_id; // Identifier of the session
};

/*
 * Existing task filtering criteria
 */
struct filter {
    enum task_filter_t filter_type; // Filtering criteria
    uint32_t id;                    // PID, TID, or UID
};

/*
 * Keep information relevant for the correct functioning of the tracing and
 * enforcement session
 */
struct session {
    uint32_t id; // Identifier of the session

    /* Execution mode */
    bool is_tracing;  // Tracing vs Enforcement
    bool is_stacking; // Phases vs Stacking

    /* Filtering info */
    enum task_filter_t filter_type; // Filtering criteria
    uint32_t filter_id;             // PID, TID, or UID

    /* Enforcement info */
    enum action action; // Enforcement action
    uint8_t error_code; // Return value used by the error injection function

    /*
     * These are used to determine when to stop tracing
     * If we have attached the tracer to the target task and there are no
     * tracee tasks left, we can stop tracing
     */
    bool is_attached;           // Marks the attachment to the target task
    uint64_t tracee_task_count; // Number of tracee tasks
    bool is_active;             // Marks whether the session is currently active
};

#endif /* __SESSION_H */
