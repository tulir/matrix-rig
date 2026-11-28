// SPDX-License-Identifier: MPL-2.0
#define CL_TARGET_OPENCL_VERSION 120
#ifdef __APPLE__
#define CL_SILENCE_DEPRECATION
#include <OpenCL/opencl.h>
#else
#include <CL/cl.h>
#include <CL/cl_ext.h>
#endif
#ifndef CL_PLATFORM_NOT_FOUND_KHR
#define CL_PLATFORM_NOT_FOUND_KHR -1001
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "opencl.h"

struct rig_context {
    cl_context context;
    cl_command_queue queue;
    cl_program program;
    cl_kernel kernel;
    cl_mem result;
    size_t local_size;
    int profiling;
};

static int fail(rig_error *error, const char *format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(error->message, sizeof(error->message), format, args);
    va_end(args);
    return -1;
}

static int enumerate(cl_device_id **devices, cl_uint *count, rig_error *error) {
    *devices = NULL;
    *count = 0;
    cl_uint platform_count = 0;
    cl_int status = clGetPlatformIDs(0, NULL, &platform_count);
    if (status == CL_PLATFORM_NOT_FOUND_KHR || (status == CL_SUCCESS && platform_count == 0))
        return fail(error, "No OpenCL platforms found; install an OpenCL device runtime");
    if (status != CL_SUCCESS)
        return fail(error, "clGetPlatformIDs failed (%d)", status);
    cl_platform_id *platforms = calloc(platform_count, sizeof(*platforms));
    if (!platforms)
        return fail(error, "Out of memory enumerating OpenCL platforms");
    status = clGetPlatformIDs(platform_count, platforms, NULL);
    if (status != CL_SUCCESS) {
        free(platforms);
        return fail(error, "clGetPlatformIDs failed (%d)", status);
    }
    for (cl_uint i = 0; i < platform_count; i++) {
        cl_uint n = 0;
        status = clGetDeviceIDs(platforms[i], CL_DEVICE_TYPE_ALL, 0, NULL, &n);
        if (status == CL_DEVICE_NOT_FOUND)
            continue;
        if (status != CL_SUCCESS) {
            fail(error, "clGetDeviceIDs failed (%d)", status);
            goto failed;
        }
        if (n > UINT32_MAX - *count) {
            fail(error, "Too many OpenCL devices");
            goto failed;
        }
        cl_device_id *resized = realloc(*devices, ((size_t)*count + n) * sizeof(**devices));
        if (!resized) {
            fail(error, "Out of memory enumerating OpenCL devices");
            goto failed;
        }
        *devices = resized;
        status = clGetDeviceIDs(platforms[i], CL_DEVICE_TYPE_ALL, n, *devices + *count, NULL);
        if (status != CL_SUCCESS) {
            fail(error, "clGetDeviceIDs failed (%d)", status);
            goto failed;
        }
        *count += n;
    }
    free(platforms);
    if (*count == 0)
        return fail(error, "No OpenCL devices found; check the device runtime and device permissions");
    return 0;
failed:
    free(platforms);
    free(*devices);
    *devices = NULL;
    *count = 0;
    return -1;
}

static void device_string(cl_device_id device, cl_device_info field, char *out, size_t capacity) {
    size_t size = 0;
    if (clGetDeviceInfo(device, field, 0, NULL, &size) != CL_SUCCESS || size == 0)
        return;
    char *value = malloc(size);
    if (!value)
        return;
    if (clGetDeviceInfo(device, field, size, value, NULL) == CL_SUCCESS)
        snprintf(out, capacity, "%.*s", (int)(size - 1), value);
    free(value);
}

int rig_devices(rig_device_info **info, uint32_t *count, rig_error *error) {
    cl_device_id *devices;
    cl_uint n;
    if (enumerate(&devices, &n, error) != 0)
        return -1;
    *info = calloc(n, sizeof(**info));
    if (!*info) {
        free(devices);
        return fail(error, "Out of memory listing OpenCL devices");
    }
    for (cl_uint i = 0; i < n; i++) {
        cl_device_type type = 0;
        cl_bool available = CL_FALSE, compiler = CL_FALSE;
        device_string(devices[i], CL_DEVICE_NAME, (*info)[i].name, sizeof((*info)[i].name));
        device_string(devices[i], CL_DEVICE_VENDOR, (*info)[i].vendor, sizeof((*info)[i].vendor));
        clGetDeviceInfo(devices[i], CL_DEVICE_TYPE, sizeof(type), &type, NULL);
        clGetDeviceInfo(devices[i], CL_DEVICE_AVAILABLE, sizeof(available), &available, NULL);
        clGetDeviceInfo(devices[i], CL_DEVICE_COMPILER_AVAILABLE, sizeof(compiler), &compiler, NULL);
        (*info)[i].gpu = (type & CL_DEVICE_TYPE_GPU) != 0;
        (*info)[i].available = available && compiler;
    }
    *count = n;
    free(devices);
    return 0;
}

void rig_close(rig_context *ctx) {
    if (!ctx)
        return;
    if (ctx->result) clReleaseMemObject(ctx->result);
    if (ctx->kernel) clReleaseKernel(ctx->kernel);
    if (ctx->program) clReleaseProgram(ctx->program);
    if (ctx->queue) clReleaseCommandQueue(ctx->queue);
    if (ctx->context) clReleaseContext(ctx->context);
    free(ctx);
}

rig_context *rig_open(uint32_t device_index, const char *source, int profiling, rig_error *error) {
    cl_device_id *devices;
    cl_uint n;
    if (enumerate(&devices, &n, error) != 0)
        return NULL;
    if (device_index >= n) {
        free(devices);
        fail(error, "OpenCL device index %u is out of range", device_index);
        return NULL;
    }
    cl_device_id device = devices[device_index];
    free(devices);
    cl_bool little = CL_FALSE;
    const uint32_t endian_probe = 1;
    cl_int status = clGetDeviceInfo(device, CL_DEVICE_ENDIAN_LITTLE, sizeof(little), &little, NULL);
    if (status != CL_SUCCESS || little != (*(const unsigned char *)&endian_probe == 1)) {
        fail(error, "OpenCL device and host must have matching byte order");
        return NULL;
    }
    rig_context *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        fail(error, "Out of memory creating OpenCL context");
        return NULL;
    }
    const char *operation = "clCreateContext";
    ctx->context = clCreateContext(NULL, 1, &device, NULL, NULL, &status);
    if (status != CL_SUCCESS) goto failed;
    operation = "clCreateCommandQueue";
    ctx->profiling = profiling;
    ctx->queue = clCreateCommandQueue(ctx->context, device, profiling ? CL_QUEUE_PROFILING_ENABLE : 0, &status);
    if (status != CL_SUCCESS) goto failed;
    operation = "clCreateProgramWithSource";
    ctx->program = clCreateProgramWithSource(ctx->context, 1, &source, NULL, &status);
    if (status != CL_SUCCESS) goto failed;
    status = clBuildProgram(ctx->program, 1, &device, "-cl-std=CL1.2", NULL, NULL);
    if (status != CL_SUCCESS) {
        size_t size = 0;
        clGetProgramBuildInfo(ctx->program, device, CL_PROGRAM_BUILD_LOG, 0, NULL, &size);
        char *log = calloc(size + 1, 1);
        if (log)
            clGetProgramBuildInfo(ctx->program, device, CL_PROGRAM_BUILD_LOG, size, log, NULL);
        fail(error, "OpenCL kernel build failed (%d):\n%s", status, log ? log : "Build log unavailable");
        free(log);
        rig_close(ctx);
        return NULL;
    }
    operation = "clCreateKernel";
    ctx->kernel = clCreateKernel(ctx->program, "search", &status);
    if (status != CL_SUCCESS) goto failed;
    operation = "clCreateBuffer";
    ctx->result = clCreateBuffer(ctx->context, CL_MEM_READ_WRITE, sizeof(cl_uint), NULL, &status);
    if (status != CL_SUCCESS) goto failed;
    operation = "clSetKernelArg(result)";
    status = clSetKernelArg(ctx->kernel, 2, sizeof(ctx->result), &ctx->result);
    if (status != CL_SUCCESS) goto failed;
    size_t max_size = 1, preferred = 1;
    clGetKernelWorkGroupInfo(ctx->kernel, device, CL_KERNEL_WORK_GROUP_SIZE, sizeof(max_size), &max_size, NULL);
    clGetKernelWorkGroupInfo(ctx->kernel, device, CL_KERNEL_PREFERRED_WORK_GROUP_SIZE_MULTIPLE, sizeof(preferred), &preferred, NULL);
    size_t item_sizes_bytes = 0;
    if (clGetDeviceInfo(device, CL_DEVICE_MAX_WORK_ITEM_SIZES, 0, NULL, &item_sizes_bytes) == CL_SUCCESS) {
        size_t *item_sizes = malloc(item_sizes_bytes);
        if (item_sizes && item_sizes_bytes >= sizeof(*item_sizes) &&
            clGetDeviceInfo(device, CL_DEVICE_MAX_WORK_ITEM_SIZES, item_sizes_bytes, item_sizes, NULL) == CL_SUCCESS &&
            max_size > item_sizes[0])
            max_size = item_sizes[0];
        free(item_sizes);
    }
    ctx->local_size = preferred > 64 ? preferred : preferred * 4;
    if (ctx->local_size > max_size) ctx->local_size = max_size;
    if (ctx->local_size == 0) ctx->local_size = 1;
    return ctx;
failed:
    fail(error, "%s failed (%d)", operation, status);
    rig_close(ctx);
    return NULL;
}

int rig_search(rig_context *ctx, uint64_t start, uint32_t count, uint32_t *match, uint64_t *kernel_ns, rig_error *error) {
    *kernel_ns = 0;
    cl_event kernel_event = NULL;
    if (count == 0 || start >= (UINT64_C(1) << 48) || count > (UINT64_C(1) << 48) - start)
        return fail(error, "Invalid nonce batch");
    if ((uint64_t)count + ctx->local_size - 1 > SIZE_MAX)
        return fail(error, "Nonce batch is too large for this host");
    cl_ulong base = start;
    cl_uint size = count, sentinel = count;
    const char *operation = "clEnqueueFillBuffer";
    cl_int status = clEnqueueFillBuffer(ctx->queue, ctx->result, &sentinel, sizeof(sentinel), 0, sizeof(sentinel), 0, NULL, NULL);
    if (status != CL_SUCCESS) goto failed;
    operation = "clSetKernelArg(start)";
    status = clSetKernelArg(ctx->kernel, 0, sizeof(base), &base);
    if (status != CL_SUCCESS) goto failed;
    operation = "clSetKernelArg(count)";
    status = clSetKernelArg(ctx->kernel, 1, sizeof(size), &size);
    if (status != CL_SUCCESS) goto failed;
    size_t global = ((size_t)count + ctx->local_size - 1) / ctx->local_size * ctx->local_size;
    operation = "clEnqueueNDRangeKernel";
    status = clEnqueueNDRangeKernel(ctx->queue, ctx->kernel, 1, NULL, &global, &ctx->local_size, 0, NULL, ctx->profiling ? &kernel_event : NULL);
    if (status != CL_SUCCESS) goto failed;
    operation = "clEnqueueReadBuffer";
    status = clEnqueueReadBuffer(ctx->queue, ctx->result, CL_TRUE, 0, sizeof(*match), match, 0, NULL, NULL);
    if (status != CL_SUCCESS) goto failed;
    if (kernel_event) {
        cl_ulong started, ended;
        operation = "clGetEventProfilingInfo(start)";
        status = clGetEventProfilingInfo(kernel_event, CL_PROFILING_COMMAND_START, sizeof(started), &started, NULL);
        if (status != CL_SUCCESS) goto failed;
        operation = "clGetEventProfilingInfo(end)";
        status = clGetEventProfilingInfo(kernel_event, CL_PROFILING_COMMAND_END, sizeof(ended), &ended, NULL);
        if (status != CL_SUCCESS) goto failed;
        *kernel_ns = ended - started;
        clReleaseEvent(kernel_event);
    }
    return 0;
failed:
    if (kernel_event) clReleaseEvent(kernel_event);
    return fail(error, "%s failed (%d)", operation, status);
}
