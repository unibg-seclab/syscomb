#include <stdio.h>
#include <dirent.h>
#include <unistd.h>
#include <stdlib.h>
#include <limits.h>

int main() {
    struct dirent *entry;
    DIR *dir = opendir("/proc/self/fd");
    char path[PATH_MAX];
    char target[PATH_MAX];

    if (dir == NULL) {
        perror("Unable to open /proc/self/fd");
        return EXIT_FAILURE;
    }

    printf("%-5s | %s\n", "FD", "TARGET");
    printf("--------------------------------------------------\n");

    while ((entry = readdir(dir)) != NULL) {
        // Skip the "." and ".." directories
        if (entry->d_name[0] == '.') {
            continue;
        }

        // Build the full path to the symlink: /proc/self/fd/<num>
        snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);

        // Read the target of the symbolic link
        ssize_t len = readlink(path, target, sizeof(target) - 1);
        
        if (len != -1) {
            target[len] = '\0'; // Null-terminate the string
            printf("%-5s | %s\n", entry->d_name, target);
        } else {
            printf("%-5s | [Could not resolve target]\n", entry->d_name);
        }
    }

    closedir(dir);
    return EXIT_SUCCESS;
}
