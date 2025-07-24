/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include "hashset.h"

#define INITIAL_CAPACITY 101 // prime number for better distribution
#define LOAD_FACTOR_THRESHOLD 0.75
#define GROWTH_FACTOR 2

// Simple DJB2-like hash function for strings
size_t hash_string(const char* str, size_t capacity) {
    unsigned long hash = 5381; // prime number
    int c;
    while ((c = *str++)) {
        hash = ((hash << 5) + hash) + c; // hash * 33 + c
    }
    return hash % capacity;
}

// Helper: Check if a number is prime (for choosing new capacity)
bool is_prime(size_t num) {
    if (num <= 1) return false;
    for (size_t i = 2; i * i <= num; i++) {
        if (num % i == 0) return false;
    }
    return true;
}

// Helper: Find the next prime number >= start_val
size_t find_next_prime(size_t start_val) {
    size_t num = start_val;
    while (!is_prime(num)) {
        num++;
    }
    return num;
}

HashSet* hashset_create() {
    HashSet* set = (HashSet*)malloc(sizeof(HashSet));
    if (set == NULL) {
        perror("Failed to allocate hashset");
        return NULL;
    }

    set->capacity = INITIAL_CAPACITY;
    set->size = 0;
    set->buckets = (Node**)calloc(set->capacity, sizeof(Node*));
    if (set->buckets == NULL) {
        perror("Failed to allocate buckets");
        free(set);
        return NULL;
    }
    return set;
}

void hashset_resize(HashSet* set) {
    if (set == NULL) return;

    size_t old_capacity = set->capacity;
    Node** old_buckets = set->buckets;

    // Choose new capacity
    set->capacity = find_next_prime(old_capacity * GROWTH_FACTOR);

    // Allocate new buckets
    set->buckets = (Node**)calloc(set->capacity, sizeof(Node*));
    if (set->buckets == NULL) {
        perror("Failed to reallocate buckets during resize");
        // Handle error by reverting to old state
        set->buckets = old_buckets;
        set->capacity = old_capacity;
        return;
    }


    // Rehash all existing elements from old_buckets to new_buckets
    set->size = 0;
    for (size_t i = 0; i < old_capacity; i++) {
        Node* current = old_buckets[i];
        while (current != NULL) {
            Node* next_node = current->next; // keep track of the next node

            // Re-add to the new hash set
            // We do not call hashset_add to avoid unnecessary memory copies
            size_t new_index = hash_string(current->key, set->capacity);
            current->next = set->buckets[new_index];
            set->buckets[new_index] = current;
            set->size++;

            current = next_node;
        }
    }

    free(old_buckets);
}

bool hashset_add(HashSet* set, const char* str) {
    if (set == NULL || str == NULL) return false;

    size_t index = hash_string(str, set->capacity);

    // Check if the string already exists in the bucket
    Node* current = set->buckets[index];
    while (current != NULL) {
        if (strcmp(current->key, str) == 0) {
            // String already exists, no need to add
            return false;
        }
        current = current->next;
    }

    // String does not exist, add new node
    Node* new_node = (Node*)malloc(sizeof(Node));
    if (new_node == NULL) {
        perror("Failed to allocate new node");
        return false;
    }
    new_node->key = strdup(str);
    if (new_node->key == NULL) {
        perror("Failed to duplicate string");
        free(new_node);
        return false;
    }

    // Add to the beginning of the linked list
    new_node->next = set->buckets[index];
    set->buckets[index] = new_node;
    set->size++;

    if ((float)set->size / set->capacity > LOAD_FACTOR_THRESHOLD) {
        hashset_resize(set);
    }

    return true;
}

bool hashset_contains(const HashSet* set, const char* str) {
    if (set == NULL || str == NULL) return false;

    size_t index = hash_string(str, set->capacity);
    Node* current = set->buckets[index];

    while (current != NULL) {
        if (strcmp(current->key, str) == 0) {
            return true;
        }
        current = current->next;
    }
    return false;
}

bool hashset_remove(HashSet* set, const char* str) {
    if (set == NULL || str == NULL) return false;

    size_t index = hash_string(str, set->capacity);
    Node* current = set->buckets[index];
    Node* prev = NULL;

    while (current != NULL) {
        if (strcmp(current->key, str) == 0) {
            if (prev == NULL) {
                // Node to remove is the head
                set->buckets[index] = current->next;
            } else {
                // Node to remove is in the middle or end
                prev->next = current->next;
            }
            free(current->key); // Free the duplicated string
            free(current);      // Free the node itself
            set->size--;
            return true;
        }
        prev = current;
        current = current->next;
    }
    return false;
}

void hashset_free(HashSet* set) {
    if (set == NULL) return;

    for (size_t i = 0; i < set->capacity; i++) {
        Node* current = set->buckets[i];
        while (current != NULL) {
            Node* temp = current;
            current = current->next;
            free(temp->key); // free duplicated string
            free(temp);      // free node
        }
    }
    free(set->buckets); // free array of buckets
    free(set);          // free hash set structure
}
