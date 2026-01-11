#include "pinning.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "probes.h"
#include "utils.h"

int pin_links(struct syscomb_bpf *skel) {
    struct bpf_object_skeleton *obj = skel->skeleton;
    struct bpf_program *prog;
    char *prog_name;
    int instance;
    char path[256];
    struct bpf_link *link;
    int err;

    // Avoid conflict with existing pinned programs
    // NOTE: We use this specific program because it is always loaded and
    // attached
    prog = skel->progs.inherit_state_info;
    prog_name = (char *)bpf_program__name(prog);
    srand(time(NULL));
    do {
        instance = rand();
        snprintf(path, sizeof(path), "/sys/fs/bpf/syscomb/%d-%s", instance,
                 prog_name);
    } while (access(path, F_OK) == 0);

    // Pin all eBPF program links
    for (int i = 0; i < obj->prog_cnt; i++) {
        link = *obj->progs[i].link;
        if (!link) {
            // Skip programs not attached
            continue;
        }

        prog = *obj->progs[i].prog;
        prog_name = (char *)bpf_program__name(prog);
        snprintf(path, sizeof(path), "/sys/fs/bpf/syscomb/%d-%s", instance,
                 prog_name);

        err = bpf_link__pin(link, path);
        if (err) {
            fprintf(stderr, "failed to pin link at %s: %s\n", path,
                    strerror(-err));
            return err;
        }
    }

    return instance;
}

void unpin_links(struct syscomb_bpf *skel) {
    struct bpf_object_skeleton *obj;
    struct bpf_link *link;
    int err;

    if (!skel)
        return;

    obj = skel->skeleton;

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

int pin_session_links(struct syscomb_bpf *skel, uint32_t instance,
                      uint32_t session_id, struct bpf_link **session_links) {
    int err;
    char path[256];
    struct bpf_link *link;
    struct bpf_program *progs[UPROBE_NUMBER];

    // We initialize the array this way to explicitly match the enum order
    progs[UPROBE_ENABLE_CHILD_PROCESS_TRACING] = skel->progs.enable_child_process_tracing;
    progs[UPROBE_TRIGGER_STATE_TRANSITION] = skel->progs.trigger_state_transition;
    progs[UPROBE_TRIGGER_ENTER_STATE_TRANSITION] = skel->progs.trigger_enter_state_transition;
    progs[UPROBE_TRIGGER_EXIT_STATE_TRANSITION] = skel->progs.trigger_exit_state_transition;

    for (int i = 0; i < UPROBE_NUMBER; i++) {
        link = session_links[i];
        if (!link) {
            // Skip programs not attached
            continue;
        }

        snprintf(path, sizeof(path), "/sys/fs/bpf/syscomb/%d-%s-%d", instance,
                 bpf_program__name(progs[i]), session_id);

        err = bpf_link__pin(link, path);
        if (err) {
            fprintf(stderr, "failed to pin session link at %s: %s\n", path,
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

void unpin_session_links(struct bpf_link **session_links) {
    int err;
    struct bpf_link *link;

    for (int i = 0; i < UPROBE_NUMBER; i++) {
        link = session_links[i];
        if (!link) {
            // Skip programs not attached
            continue;
        }

        err = bpf_link__unpin(link);
        if (err && err != -ENOENT) {
            fprintf(stderr, "failed to unpin session link: %s\n",
                    strerror(-err));
        }
    }
}
