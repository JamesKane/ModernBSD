# ModernBSD M6 Interleaved Benchmark Baseline (Charter D12)

Measured interleaved (**ModernBSD -> Stock FreeBSD GENERIC -> ModernBSD -> Stock FreeBSD GENERIC**)
on identical QEMU NVMe hardware (`4 CPUs`, `2 GiB RAM`, unmodified FreeBSD 16.0-CURRENT userland).
Per Charter D12 (settled in M6), this baseline is measured and recorded in M6 and enforced against
the ~5% micro / ~1% broad performance bar starting in M7.

## `amd64`

| Metric | ModernBSD | Stock FreeBSD GENERIC | Direction |
|---|---:|---:|---|
| `getpid` syscall latency | 240 ns | 83 ns | lower is better |
| `fork + exit` lifecycle | 694 us | 240 us | lower is better |
| `pipe` 64 KiB bandwidth | 338 MiB/s | 4434 MiB/s | higher is better |
| `mmap` anon page fault | 38925 ns | 7414 ns | lower is better |
| NVMe 4 KiB read IOPS | 14529 IOPS | 20529 IOPS | higher is better |
| TCP loopback bandwidth | 59 MiB/s | 1135 MiB/s | higher is better |
| Broad VFS+tar+cksum workload | 1974 ms | 151 ms | lower is better |

## `arm64`

| Metric | ModernBSD | Stock FreeBSD GENERIC | Direction |
|---|---:|---:|---|
| `getpid` syscall latency | 3605 ns | 1385 ns | lower is better |
| `fork + exit` lifecycle | 2036 us | 1226 us | lower is better |
| `pipe` 64 KiB bandwidth | 64 MiB/s | 463 MiB/s | higher is better |
| `mmap` anon page fault | 16661 ns | 18118 ns | lower is better |
| NVMe 4 KiB read IOPS | 15934 IOPS | 4223 IOPS | higher is better |
| TCP loopback bandwidth | 1 MiB/s | 172 MiB/s | higher is better |
| Broad VFS+tar+cksum workload | 1980 ms | 560 ms | lower is better |

## `riscv64`

| Metric | ModernBSD | Stock FreeBSD GENERIC | Direction |
|---|---:|---:|---|
| `getpid` syscall latency | 9668 ns | 2024 ns | lower is better |
| `fork + exit` lifecycle | 8342 us | 3368 us | lower is better |
| `pipe` 64 KiB bandwidth | 15 MiB/s | 136 MiB/s | higher is better |
| `mmap` anon page fault | 76906 ns | 52799 ns | lower is better |
| NVMe 4 KiB read IOPS | 5337 IOPS | 5350 IOPS | higher is better |
| TCP loopback bandwidth | 8 MiB/s | 79 MiB/s | higher is better |
| Broad VFS+tar+cksum workload | 4902 ms | 1757 ms | lower is better |

