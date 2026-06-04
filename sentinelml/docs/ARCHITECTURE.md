# SentinelML Architectural Specifications

This document defines the architectural design, event pipelines, memory mapping protocols, and processing configurations of SentinelML.

---

## 1. Core Structural Pipeline

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   LINUX KERNEL space                                   │
│                                                                                        │
│  [syscall args] ----> eBPF Attachment ----> BPF Ringbuffer Map ----> Zero-Copy Shared  │
│                           (Verifier-Checked C)      (sentinel_events)        Ring Memory       │
└───────────────────────────────────────────────────────────────────────────┬────────────┘
                                                                            │
                                                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                  USERSPACE daemon                                      │
│                                                                                        │
│       Tokio Async Stream Collector <----------------──────────────────────┘            │
│                     │                                                                  │
│                     ▼                                                                  │
│       Dynamic Container Context Enricher (/sys/fs/cgroup matching)                      │
│                     │                                                                  │
│                     ▼                                                                  │
│       Rule, Statistical & Anomaly Evaluation Engine                                     │
│                     │                                                                  │
│                     ▼                                                                  │
│               Alert Generation ----> Axum Web REST API / Prometheus metrics            │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. eBPF Hook Internals & Attachment Logic

SentinelML's high performance is rooted in selective kernel hook attachments. Instead of general execution intercepts, SentinelML attaches to specific tracepoints and kprobes that provide high signal-to-noise ratio:

### A. Tracepoint: `syscalls/sys_enter_execve`
*   **Purpose**: Capture process spawn actions along with program parameters and execution paths.
*   **eBPF implementation**: Matches the executable target argument pointer. Pre-filters core paths and matches the real parent ID (`tgid` and `real_parent` task fields) to track process tree histories.

### B. Kprobe: `do_sys_openat2`
*   **Purpose**: Capture file access, directory reads, and weight matrices loading.
*   **eBPF implementation**: Reads the incoming filename parameter dynamically using `bpf_probe_read_user_str`. It targets the target flag settings (`O_RDONLY`, `O_WRONLY`) and denies execution if non-ML groups access sensitive weights.

### C. Tracepoint: `syscalls/sys_enter_connect`
*   **Purpose**: Identify outgoing exfiltration points, connection hooks, and communication ports.
*   **eBPF implementation**: Matches socket descriptors. Resolves IP socket details (IP addresses, families, connection ports) and parses them into userspace alerts if they match suspicious pools.

### D. Kprobe: `nvidia_ioctl`
*   **Purpose**: Capture raw CUDA and NVIDIA hardware command execution.
*   **eBPF implementation**: Attaches to the kernel-resident NVIDIA graphic ioctl write queues, intercepting raw context loads and memory requests.

---

## 3. Storage Efficiency & Lockless Ring Buffers

To minimize kernel-to-userspace process switches, SentinelML utilizes a lockless multi-page BPF ring-buffer (`BPF_MAP_TYPE_RINGBUF`):
1. **Zero-Copy Memory Allocations**: Memory pages in the ring-buffer map are shared directly with the userspace buffer. When raw hooks write event structures inside the ring, userspace threads read the memory directly from the same addresses without copy actions.
2. **Dynamic Backpressure**: In high-velocity pipelines (exceeding 1M events per second), if userspace processing threads become saturated, eBPF programs drop events gracefully (`bpf_ringbuf_reserve` returning Null) rather than blocking kernel tasks.

---

## 4. Userspace Rust Multiplexing Daemon

The Userspace SentinelML Daemon is built with modern systems programming concepts to guarantee thread-safe processing:
*   **Asynchronous Engine (Tokio)**: Standard multithreading models incur heavy scheduling context costs. SentinelML allocates work dynamically inside lightweight green threads, keeping CPU footprints below 0.15% overall.
*   **Memory Safety (Zero-Unsafe Core)**: Our userspace parser implements complete type safety, safe references bounds, and strict borrow checks to guarantee that buffer manipulations cannot trigger race conditions or memory leaks.
*   **Prometheus Exposer**: High-frequency metrics counters are exposed natively on Port 3000 to easily hook into production Grafana/Prometheus clusters.
