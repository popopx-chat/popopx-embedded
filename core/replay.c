/*
 * PECS v1.0 - anti-replay sliding window.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

void popopx_replay_init(popopx_replay_window *win)
{
    if (!win)
        return;
    win->bitmap = 0;
    win->latest = 0;
    win->initialized = 0;
}

int popopx_replay_check(const popopx_replay_window *win, uint64_t seq)
{
    uint64_t diff;

    if (!win)
        return 0;
    if (!win->initialized || seq > win->latest)
        return 1;
    diff = win->latest - seq;
    if (diff >= PECS_REPLAY_WINDOW)
        return 0;
    return (win->bitmap >> diff) & 1 ? 0 : 1;
}

void popopx_replay_commit(popopx_replay_window *win, uint64_t seq)
{
    uint64_t diff;

    if (!win)
        return;
    if (!win->initialized || seq > win->latest) {
        diff = win->initialized ? seq - win->latest : PECS_REPLAY_WINDOW;
        if (diff >= PECS_REPLAY_WINDOW)
            win->bitmap = 0;
        else
            win->bitmap <<= diff;
        win->bitmap |= 1;
        win->latest = seq;
        win->initialized = 1;
        return;
    }
    diff = win->latest - seq;
    if (diff < PECS_REPLAY_WINDOW)
        win->bitmap |= (uint64_t)1 << diff;
}
