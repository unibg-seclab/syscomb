/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __UTILS_H
#define __UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// Taken from the kernel https://lkml.org/lkml/2007/3/9/10.
// This macro calculates an array size and gives an error if we pass
// a pointer to it.
#define ARRAY_SIZE(arr)                                               \
    (sizeof(arr) / sizeof((arr)[0]) +                                 \
     sizeof(typeof(int[1 - 2 * !!__builtin_types_compatible_p(        \
                                   typeof(arr), typeof(&arr[0]))])) * \
         0)

/*
 * Get absolute binary path (it is up to the callee to free the returned
 * pointer)
 */
char *get_absolute_binary_path(char *path);

/*
 * Replace binary path with its absolute path (it assumes that *path can be
 * freed and its new value will be freed by the caller)
 *
 * Return 0 on success, otherwise it returns an error code
 */
int replace_with_absolute_binary_path(char **path);

/*
 * Check if the string is a hex number
 */
bool is_hex_string(char *str);

/*
 * Parse hex encoded offset to integer value. Returns 0 if the string is a valid
 * integer
 */
int parse_offset(const char *str, size_t *result);

/*
 * Get binary path, symbol, and offset from the attachment point string
 */
int get_path_sym_and_offset(char *attachment_point, char **path, char **sym,
                            size_t *offset);

/*
 * Get user id of the original user (i.e., the user before the execution of
 * sudo)
 */
uid_t get_original_uid();

/*
 * Get group id of the original group (i.e., the group before the execution of
 * sudo)
 */
gid_t get_original_gid();

/*
 * Resume environment variables to what they were before running sudo
 */
int resume_env_variables();

/*
 * Get memory address where the ELF binary starts the execution of the code
 */
int get_elf_entry_point(char *path, uint64_t *ep);

// Gets the content of a given section in the ELF at path `path`.
// Returns `0` on success, `1` on error.
// It allocates `section_content` and it is up to the caller to free the memory
// (unless an error is given).
int get_elf_section(char *path, const char *section_name, char **section_content);
/*
 * Run command with the fork-exec pattern

 * After the fork, i.e., during the pre-exec stage, the child process drops user
 * permissions and waits for the notification of the parent before executing the
 * command
 *
 * Returns 0 on success, otherwise an error code
 */
int setup_command_runner(char **command_and_args, uid_t uid, gid_t gid, pid_t *pid);

/*
 * Send signal to the process and wait for it to exit.
 * This is necessary to ensure no loss of syscall events.
 */
int kill_and_wait_process(pid_t pid);

/*
 * Send signal to the child process and wait for it to exit.
 * This is necessary to ensure no loss of syscall events.
 */
int kill_and_wait_child_process(pid_t pid);

/*
 * Get the real user identifier of a given process identifier
 * Return the real user identifier on success, INVALID_UID on error
 */
uid_t pgetuid(int pid);

/*
 * Get the parent process identifier of a given process identifier from
 * https://stackoverflow.com/a/73694926
 * Return the parent process identifier on success, 0 on error
 */
pid_t pgetppid(int pid);

/*
 * Check if the given user and group ids have the requested permissions on
 * the given path
 */
bool has_file_permissions(uid_t uid, gid_t gid, char *path, int perm);

/*
 * Check if the given string is composed only of digits
 */
bool is_digit_string(char *str);

#endif /* __UTILS_H */
