// SPDX-License-Identifier: MPL-2.0
#ifndef MATRIX_RIG_OPENCL_H
#define MATRIX_RIG_OPENCL_H

#include <stdint.h>

typedef struct rig_context rig_context;
typedef struct { char message[8192]; } rig_error;
typedef struct {
    char name[256];
    char vendor[256];
    int gpu;
    int available;
} rig_device_info;

int rig_devices(rig_device_info **info, uint32_t *count, rig_error *error);
rig_context *rig_open(uint32_t device_index, const char *source, int profiling, rig_error *error);
int rig_search(rig_context *ctx, uint64_t start, uint32_t count, uint32_t *match, uint64_t *kernel_ns, rig_error *error);
void rig_close(rig_context *ctx);

#endif
