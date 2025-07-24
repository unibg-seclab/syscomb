/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __HASHSET_H
#define __HASHSET_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

// Node of the linked list used to handle collisions
typedef struct Node {
    char* key;
    struct Node* next;
} Node;

// Hash set structure
typedef struct HashSet {
    Node** buckets;       // Array of pointers to Node (heads of linked lists)
    size_t capacity;      // Size of the buckets array
    size_t size;          // Number of elements currently in the hash set
} HashSet;

HashSet* hashset_create();
bool hashset_add(HashSet* set, const char* str);
bool hashset_contains(const HashSet* set, const char* str);
bool hashset_remove(HashSet* set, const char* str);
void hashset_free(HashSet* set);

#endif /* __HASHSET_H */
