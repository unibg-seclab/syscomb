/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include "hashmap.h"

#define INITIAL_CAPACITY 101 // prime number for better distribution
#define LOAD_FACTOR_THRESHOLD 0.75
#define GROWTH_FACTOR 2

// Simple DJB2-like hash function for strings
size_t hash_string(const char *str, size_t capacity) {
    unsigned long hash = 5381; // prime number
    int c;
    while ((c = *str++)) {
        hash = ((hash << 5) + hash) + c; // hash * 33 + c
    }
    return hash % capacity;
}

// Helper: Check if a number is prime (for choosing new capacity)
bool is_prime(size_t num) {
    if (num <= 1)
        return false;
    for (size_t i = 2; i * i <= num; i++) {
        if (num % i == 0)
            return false;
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

HashMap *hashmap_create() {
    HashMap *map = (HashMap *)malloc(sizeof(HashMap));
    if (map == NULL) {
        perror("Failed to allocate hashmap");
        return NULL;
    }
    map->capacity = INITIAL_CAPACITY;
    map->size = 0;
    map->buckets = (Node **)calloc(map->capacity, sizeof(Node *));
    if (map->buckets == NULL) {
        perror("Failed to allocate buckets");
        free(map);
        return NULL;
    }

    return map;
}

void hashmap_resize(HashMap *map) {
    if (map == NULL)
        return;

    size_t old_capacity = map->capacity;
    Node **old_buckets = map->buckets;

    // Choose new capacity
    map->capacity = find_next_prime(old_capacity * GROWTH_FACTOR);

    // Allocate new buckets
    map->buckets = (Node **)calloc(map->capacity, sizeof(Node *));
    if (map->buckets == NULL) {
        perror("Failed to reallocate buckets during resize");
        // Handle error by reverting to old state
        map->buckets = old_buckets;
        map->capacity = old_capacity;
        return;
    }

    // Rehash all existing elements from old_buckets to new_buckets
    map->size = 0;
    for (size_t i = 0; i < old_capacity; i++) {
        Node *current = old_buckets[i];
        while (current != NULL) {
            Node *next_node = current->next; // keep track of the next node

            // Re-add to the new hash map
            // We do not call hashmap_add to avoid unnecessary memory copies
            size_t new_index = hash_string(current->key, map->capacity);
            current->next = map->buckets[new_index];
            map->buckets[new_index] = current;
            map->size++;

            current = next_node;
        }
    }

    free(old_buckets);
}

/*
 * Insert or update a key-value pair
 */
bool hashmap_put(HashMap *map, const char *key, void *value) {
    if (map == NULL || key == NULL)
        return false;

    size_t index = hash_string(key, map->capacity);

    // Check if the string already exists in the bucket
    Node *current = map->buckets[index];
    while (current != NULL) {
        if (strcmp(current->key, key) == 0) {
            // Key exists, update value
            current->value = value;
            return true;
        }
        current = current->next;
    }

    // Key does not exist, add new node
    Node *new_node = (Node *)malloc(sizeof(Node));
    if (new_node == NULL) {
        perror("Failed to allocate new node");
        return false;
    }
    new_node->key = strdup(key);
    if (new_node->key == NULL) {
        perror("Failed to duplicate string");
        free(new_node);
        return false;
    }
    new_node->value = value;

    // Add new node to the beginning of the linked list
    new_node->next = map->buckets[index];
    map->buckets[index] = new_node;
    map->size++;

    if ((float)map->size / map->capacity > LOAD_FACTOR_THRESHOLD) {
        hashmap_resize(map);
    }

    return true;
}

/*
 * Get value by key, returns NULL if not found
 */
void *hashmap_get(const HashMap *map, const char *key) {
    if (map == NULL || key == NULL)
        return NULL;
    size_t index = hash_string(key, map->capacity);
    Node *current = map->buckets[index];
    while (current != NULL) {
        if (strcmp(current->key, key) == 0) {
            return current->value;
        }
        current = current->next;
    }

    return NULL;
}

bool hashmap_remove(HashMap *map, const char *key) {
    if (map == NULL || key == NULL)
        return false;
    size_t index = hash_string(key, map->capacity);
    Node *current = map->buckets[index];
    Node *prev = NULL;

    while (current != NULL) {
        if (strcmp(current->key, key) == 0) {
            if (prev == NULL) {
                // Node to remove is the head
                map->buckets[index] = current->next;
            } else {
                // Node to remove is in the middle or end
                prev->next = current->next;
            }
            free(current->key);   // free duplicated string
            free(current->value); // free value
            free(current);        // free node itself
            map->size--;
            return true;
        }
        prev = current;
        current = current->next;
    }
    return false;
}

void hashmap_free(HashMap *map) {
    if (map == NULL)
        return;
    for (size_t i = 0; i < map->capacity; i++) {
        Node *current = map->buckets[i];
        while (current != NULL) {
            Node *temp = current;
            current = current->next;
            free(temp->key);   // free duplicated string
            free(temp->value); // free value
            free(temp);
        }
    }
    free(map->buckets); // free array of buckets
    free(map);          // free hash set structure
}
