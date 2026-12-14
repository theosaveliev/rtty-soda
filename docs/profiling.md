# Profiling

The profiling tools are optional and are not application dependencies. The commands below use `uv run --with` so they run in the project environment without adding the profiler packages to `pyproject.toml` or `uv.lock`.

Run profiles from the repository root. Replace the key and input paths with your own files.

## Memory: Memray

Memray tracks Python and native allocations. Use `--native` for this project: important allocations happen in extensions such as CFFI/libsodium, Brotli, and GMP.

```bash
uv run --with 'memray==1.21.0' -- memray run \
    --native \
    --output profile-memory.bin \
    --module rtty_soda.cli.main \
    encrypt-secret keyfile input.bin \
    --compression raw \
    --data-encoding binary \
    --output-file encrypted.bin
```

Inspect the capture:

```bash
uv run --with 'memray==1.21.0' -- memray stats profile-memory.bin
uv run --with 'memray==1.21.0' -- memray flamegraph \
    --output profile-memory.html profile-memory.bin
```

Open `profile-memory.html` in a browser. The flame graph shows allocation call stacks; the stats report summarizes allocation volume and peak memory.

For a second run that includes compression and text encoding, remove `--compression raw` and `--data-encoding binary` (or set the values you want to measure). Keep the exact same input when comparing changes.

Memray's `--native` mode adds profiling overhead. On macOS, native stack symbolication can be incomplete; Linux generally provides the best native traces. Memray supports CPython 3.15 and macOS/Linux. See [supported environments](https://bloomberg.github.io/memray/supported_environments.html).

Avoid `--trace-python-allocators` for the first pass: it records many more Python allocator events and can make the capture much slower and larger. Enable it only when investigating Python-object allocation churn.

## CPU: cProfile

`cProfile` ships with Python, so it requires no extra dependency. It measures time spent in Python functions and in the C functions called by Python, which is useful for identifying expensive calls into compression and cryptographic libraries.

```bash
uv run -- python -m cProfile \
    -o profile-cpu.prof \
    -m rtty_soda.cli.main \
    encrypt-secret keyfile input.bin \
    --compression raw \
    --data-encoding binary \
    --output-file encrypted.bin
```

Open the interactive statistics browser:

```bash
uv run -- python -m pstats profile-cpu.prof
```

At the `pstats` prompt, try:

```text
sort cumulative
stats 40
```

Use `sort tottime` to see time spent directly in each function. `cProfile` attributes the elapsed time of a C-extension call to that call, but it does not break down the internal native functions.

## CPU: py-spy (sampling)

For a lower-overhead sampled CPU profile, py-spy can create a flame graph without modifying the application:

```bash
uv run --with 'py-spy==0.4.4' -- py-spy record \
    --output profile-cpu.svg \
    -- python -m rtty_soda.cli.main \
    encrypt-secret keyfile input.bin \
    --compression raw \
    --data-encoding binary \
    --output-file encrypted.bin
```

Open `profile-cpu.svg` in a browser. py-spy supports CPython 3.15 and macOS/Linux/Windows. Native C/C++ stack sampling is platform-dependent; on macOS, use cProfile to see the total time spent inside extension calls, and use py-spy primarily for Python-level stacks. See [py-spy](https://github.com/benfred/py-spy).

## Measure peak resident memory

Memray profiles allocation activity; peak resident set size (RSS) is a useful separate measurement of the process's actual memory footprint.

On Linux:

```bash
/usr/bin/time -v uv run soda encrypt-secret keyfile input.bin \
    --compression raw --data-encoding binary -o encrypted.bin
```

Look for `Maximum resident set size`.

On macOS:

```bash
/usr/bin/time -l uv run soda encrypt-secret keyfile input.bin \
    --compression raw --data-encoding binary -o encrypted.bin
```

Look for `maximum resident set size`.

## Suggested comparison runs

Use the same input file for each run:

| Run | Compression | Encoding | Isolates |
|---|---|---|---|
| 1 | `raw` | `binary` | Encryption and buffer copies |
| 2 | `raw` | `base64` | Encoding and formatting overhead |
| 3 | `brotli` | `binary` | Compression plus encryption |
| 4 | `brotli` | `base64` | Complete default-style pipeline |

Run each profile separately. Profilers add overhead, so compare profiles with other runs made using the same profiler and options. Do not compare profiled wall-clock time directly with an unprofiled run.
