/*
 * PECS v1.0 - anti-replay window tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

int main(void)
{
    popopx_replay_window win;

    popopx_replay_init(&win);
    CHECK_INT(popopx_replay_check(&win, 0), 1);
    CHECK_INT(popopx_replay_check(&win, 1000), 1);
    /* check alone must not advance the window (no poisoning). */
    CHECK_INT(popopx_replay_check(&win, 1), 1);
    popopx_replay_commit(&win, 0);

    CHECK_INT(popopx_replay_check(&win, 0), 0);
    CHECK_INT(popopx_replay_check(&win, 1), 1);
    popopx_replay_commit(&win, 1);
    CHECK_INT(popopx_replay_check(&win, 1), 0);

    popopx_replay_commit(&win, 100);
    CHECK_INT(popopx_replay_check(&win, 100), 0);
    CHECK_INT(popopx_replay_check(&win, 37), 1); /* diff 63: still in window */
    CHECK_INT(popopx_replay_check(&win, 36), 0); /* diff 64: too old */
    CHECK_INT(popopx_replay_check(&win, 101), 1);
    CHECK_INT(popopx_replay_check(&win, 1000), 1);

    popopx_replay_commit(&win, 37);
    CHECK_INT(popopx_replay_check(&win, 37), 0);
    CHECK_INT(popopx_replay_check(&win, 38), 1);

    /* Huge jump ages the whole window out. */
    popopx_replay_commit(&win, 1ull << 40);
    CHECK_INT(popopx_replay_check(&win, 1ull << 40), 0);
    CHECK_INT(popopx_replay_check(&win, 37), 0);

    /* Duplicate commit is harmless. */
    popopx_replay_commit(&win, 1ull << 40);
    CHECK_INT(popopx_replay_check(&win, 1ull << 40), 0);

    return test_report("test_replay");
}
