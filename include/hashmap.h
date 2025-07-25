/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __HASHMAP_H
#define __HASHMAP_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

// Node of the linked list used to handle collisions
typedef struct Node {
    char* key;
    void *value;
    struct Node* next;
} Node;

// Hash set structure
typedef struct HashMap {
    Node** buckets;       // Array of pointers to Node (heads of linked lists)
    size_t capacity;      // Size of the buckets array
    size_t size;          // Number of elements currently in the hash set
} HashMap;

HashMap* hashmap_create();
bool hashmap_put(HashMap* set, const char* str, void* value);
void* hashmap_get(const HashMap* set, const char* str);
bool hashmap_remove(HashMap* set, const char* str);
void hashmap_free(HashMap* set);

#endif /* __HASHMAP_H */
