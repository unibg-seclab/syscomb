#include "pinning.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int pin_links(struct syscomb_bpf *skel) {
    struct bpf_object_skeleton *obj = skel->skeleton;
    struct bpf_program *prog;
    char *prog_name;
    int suffix;
    char path[256];
    struct bpf_link *link;
    int err;

    // Avoid conflict with existing pinned programs
    // NOTE: We use this specific program because it is always loaded and
    // attached
    prog = skel->progs.inherit_state_info;
    prog_name = (char*)bpf_program__name(prog);
    srand(time(NULL));
    do {
        suffix = rand();
        snprintf(path, sizeof(path), "/sys/fs/bpf/syscomb/%s-%d", prog_name,
                 suffix);
    } while (access(path, F_OK) == 0);

    // Pin all eBPF program links
    for (int i = 0; i < obj->prog_cnt; i++) {
        link = *obj->progs[i].link;
        if (!link) {
            // Skip programs not attached
            continue;
        }

        prog = *obj->progs[i].prog;
        prog_name = (char*)bpf_program__name(prog);
        snprintf(path, sizeof(path), "/sys/fs/bpf/syscomb/%s-%d", prog_name,
                 suffix);

        err = bpf_link__pin(link, path);
        if (err) {
            err = -err;
            fprintf(stderr, "failed to pin link at %s: %s\n", path,
                    strerror(err));
            return err;
        }
    }

    return 0;
}

void unpin_links(struct syscomb_bpf *skel) {
    struct bpf_object_skeleton *obj = skel->skeleton;
    struct bpf_link *link;
    int err;

    for (int i = 0; i < obj->prog_cnt; i++) {
        link = *obj->progs[i].link;
        if (!link) {
            // Skip programs not attached
            continue;
        }

        err = bpf_link__unpin(link);
        if (err && err != -ENOENT) {
            fprintf(stderr, "failed to unpin link: %s\n", strerror(-err));
        }
    }
}
