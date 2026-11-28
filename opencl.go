// SPDX-License-Identifier: MPL-2.0
package main

/*
#cgo !darwin pkg-config: OpenCL
#cgo darwin LDFLAGS: -framework OpenCL
#include <stdlib.h>
#include "opencl.h"
*/
import "C"

import (
	_ "embed"
	"fmt"
	"time"
	"unsafe"
)

//go:embed kernel.cl
var kernelSource string

type openCLDevice struct {
	Name, Vendor   string
	GPU, Available bool
}

func listOpenCLDevices() ([]openCLDevice, error) {
	var info *C.rig_device_info
	var count C.uint32_t
	var nativeError C.rig_error
	if C.rig_devices(&info, &count, &nativeError) != 0 {
		return nil, fmt.Errorf("%s", C.GoString(&nativeError.message[0]))
	}
	defer C.free(unsafe.Pointer(info))
	devices := make([]openCLDevice, int(count))
	for i, device := range unsafe.Slice(info, int(count)) {
		devices[i] = openCLDevice{
			Name: C.GoString(&device.name[0]), Vendor: C.GoString(&device.vendor[0]),
			GPU: device.gpu != 0, Available: device.available != 0,
		}
	}
	return devices, nil
}

func selectOpenCLDevice(devices []openCLDevice, requested int) (int, error) {
	if requested < -1 || requested >= len(devices) {
		return 0, fmt.Errorf("invalid device index %d; use --list-devices", requested)
	}
	if requested >= 0 {
		if !devices[requested].Available {
			return 0, fmt.Errorf("OpenCL device %d is unavailable or has no kernel compiler", requested)
		}
		return requested, nil
	}
	fallback := -1
	for i, device := range devices {
		if !device.Available {
			continue
		}
		if device.GPU {
			return i, nil
		}
		if fallback < 0 {
			fallback = i
		}
	}
	if fallback >= 0 {
		return fallback, nil
	}
	return 0, fmt.Errorf("no available OpenCL devices with a kernel compiler")
}

type openCLSearcher struct {
	native *C.rig_context
	stats  openCLStats
}

type openCLStats struct {
	Batches        uint64
	LastBatch      uint32
	KernelTime     time.Duration
	LastKernelTime time.Duration
}

func newOpenCLSearcher(device int, templates *eventTemplates, prefix string, profiling bool) (*openCLSearcher, error) {
	source, err := buildKernelSource(templates, prefix)
	if err != nil {
		return nil, err
	}
	nativeSource := C.CString(source)
	defer C.free(unsafe.Pointer(nativeSource))
	var nativeError C.rig_error
	var profile C.int
	if profiling {
		profile = 1
	}
	native := C.rig_open(C.uint32_t(device), nativeSource, profile, &nativeError)
	if native == nil {
		return nil, fmt.Errorf("%s", C.GoString(&nativeError.message[0]))
	}
	return &openCLSearcher{native: native}, nil
}

func (s *openCLSearcher) Close() {
	C.rig_close(s.native)
	s.native = nil
}

func (s *openCLSearcher) Search(start uint64, count uint32) (nonce uint64, found bool, err error) {
	var offset C.uint32_t
	var kernelNS C.uint64_t
	var nativeError C.rig_error
	if C.rig_search(s.native, C.uint64_t(start), C.uint32_t(count), &offset, &kernelNS, &nativeError) != 0 {
		return 0, false, fmt.Errorf("%s", C.GoString(&nativeError.message[0]))
	}
	s.stats.Batches++
	s.stats.LastBatch = count
	s.stats.LastKernelTime = time.Duration(kernelNS)
	s.stats.KernelTime += s.stats.LastKernelTime
	if uint32(offset) < count {
		return start + uint64(offset), true, nil
	}
	return 0, false, nil
}
