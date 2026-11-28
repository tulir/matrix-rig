# matrix-rig
Vanity room ID generator for Matrix room v12
([MSC4291](https://github.com/matrix-org/matrix-spec-proposals/pull/4291)).

The search runs on an OpenCL device. AMD, Intel and NVIDIA GPUs can use the
same kernel; CUDA is not required. Go handles event construction and output,
with a small C wrapper for OpenCL.

## Build

Go 1.27 or newer and a C compiler are required. Linux builds also need
pkg-config and OpenCL development files. On Debian/Ubuntu:

```sh
sudo apt-get update
sudo apt-get install gcc pkg-config ocl-icd-opencl-dev clinfo
CGO_ENABLED=1 go build -o matrix-rig .
```

On macOS, install Xcode Command Line Tools and run the same build command.
The build uses the system OpenCL framework.

You also need an OpenCL runtime supporting your GPU. The development package
provides the loader, not a GPU implementation. Check runtime installation and
device access with `clinfo -l`. In Docker, expose the GPU devices and the
appropriate runtime libraries to the container.

For development without a GPU, `pocl-opencl-icd` provides an OpenCL CPU runtime:

```sh
sudo apt-get install pocl-opencl-icd
```

The kernel is embedded in the executable and compiled by the selected OpenCL
runtime at startup. No separate shader compiler or CUDA toolkit is needed.

## Usage

List the available OpenCL devices:

```sh
./matrix-rig --list-devices
```

Generate a room as `@you:example.com` whose room ID starts with `!meow`:

```sh
./matrix-rig -u @you:example.com -p meow -m 3600
```

By default the first available GPU is selected. If there is no GPU, the first
available OpenCL device is used, which allows running through PoCL on a CPU.
Choose a specific device using its index from `--list-devices`:

```sh
./matrix-rig -d 0 -u @you:example.com -p meow -m -1
```

Use `-h` for all options:

- `-p`: Case-sensitive prefix using `A-Z`, `a-z`, `0-9`, `-` and `_`, without
  the leading `!`. Maximum length: 12 characters.
- `-m`: Search time limit in seconds (default: 30). `-1` searches until a match
  or nonce exhaustion. Initial kernel compilation is excluded. Time limits
  and interrupts are checked between batches, so an active batch may finish
  after the time limit.
- `-b`: Maximum candidates per dispatch (default: 67108864). Batches start small
  and adapt toward roughly 200 ms of work, up to this limit. Increase it if
  dispatch overhead limits throughput on a fast GPU, or lower it for more
  responsive cancellation.
- `-l`: Minimum candidates between progress reports (default: 1000000).
  Reports are also limited to once per second to keep terminal output from
  interrupting fast devices between batches.
- `--profile`: Include device kernel timings and dispatch counts in progress
  reports and print a timing summary when the search ends.
- `-i`: Starting value of the upper 16 nonce bits (default: 0). The lower
  32 bits start at zero and carry into the upper bits as the search advances.
- `-t`: Create-event timestamp in milliseconds (default: current time).
- `-c`: Custom create-event content as a JSON object.

The previous CPU `-k`/`--threads` flag has been removed: OpenCL schedules work
on the selected device.

The nonce remains six bytes, giving a total space of 2^48 candidates. Search
stops rather than wrapping when the remaining space is exhausted. Restart
with a new timestamp to search a new set of room IDs. Each extra prefix
character increases the expected work by a factor of 64.

Progress goes to stderr. On success, stdout contains the same two JSON lines
as before: the create event including its content hash, followed by the room
creation parameters. Every match is recomputed and verified using Go's
SHA-256 implementation before output. Exit status is 0 on success, 1 for
exhaustion, time limit or interruption, 2 for runtime/output errors, 3 for
flag parsing errors, and 4 for invalid input.

## Implementation

Each OpenCL work item generates one nonce and performs both SHA-256 hashes,
including the intermediate standard Base64 encoding. Only a matching nonce
is read back to the host. The final URL-safe Base64 prefix is compared as
bits, avoiding full encoding of every result.

Message padding, fixed template words and SHA-256 states for complete blocks
before the first changing byte are prepared once on the host. The kernel
uses a 16-word rolling SHA-256 schedule with unrolled rounds and OpenCL
rotate/bit-selection operations. Template data and prefix masks are compiled
into the kernel for the current event.

To investigate throughput, add `--profile` to the usual command. It reports
the last batch size and kernel duration, plus total kernel time as a fraction
of search wall time. A low fraction suggests gaps between kernel executions,
which can include driver, transfer, compilation and host overhead. A high
fraction means the kernel occupies most of the search time; it does not
measure how fully the kernel uses the GPU's compute units. Initial runtime
compilation during the first dispatch can distort short measurements.

A CPU core at 100% does not by itself establish a CPU bottleneck: busy-waiting
in NVIDIA's OpenCL driver has been [reported and acknowledged by NVIDIA](https://forums.developer.nvidia.com/t/opencl-busy-wait-still-not-fixed/46441).
Use the timing report to check whether the host is leaving gaps between
kernel executions rather than relying on CPU load or GPU temperature alone.

## Tests

```sh
go test ./...
```

OpenCL tests execute real kernels against independently constructed events
hashed with Go's SHA-256, including nonce carries, partial work groups,
message padding boundaries, custom content and prefix bit boundaries.
They skip if no usable OpenCL runtime is available. To require kernel tests
(for example, with PoCL installed):

```sh
MATRIX_RIG_REQUIRE_OPENCL=1 go test ./...
```
