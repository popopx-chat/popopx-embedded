/*
 * PECS v1.0 - anti-replay sliding window.
 *
 * Frames carry an explicit 64-bit transport sequence number. A window of the
 * last 64 accepted numbers is tracked as a bitmap. Callers MUST verify the
 * AEAD tag before committing a sequence number (check-then-commit), so a
 * forged far-ahead sequence cannot poison the window.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_REPLAY_H
#define POPOPX_PECS_REPLAY_H

#include <stdint.h>

#include "popopx/pecs_config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_replay_window {
    uint64_t bitmap;
    uint64_t latest;
    int initialized;
} popopx_replay_window;

void popopx_replay_init(popopx_replay_window *win);

/* 1 = fresh (may be committed after authentication), 0 = duplicate/too old. */
int popopx_replay_check(const popopx_replay_window *win, uint64_t seq);

/* Record a sequence number that has been authenticated. */
void popopx_replay_commit(popopx_replay_window *win, uint64_t seq);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_REPLAY_H */
