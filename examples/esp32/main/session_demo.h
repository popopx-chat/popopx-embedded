/*
 * PECS thermostat reference - on-device session proof.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef SESSION_DEMO_H
#define SESSION_DEMO_H

#include "popopx/pecs.h"

/* Full Noise XX + identity binding + one encrypted record each way between
 * two local contexts of the same identity. Returns 0 on success. */
int pecs_bench_session(const popopx_identity *id);

#endif /* SESSION_DEMO_H */
