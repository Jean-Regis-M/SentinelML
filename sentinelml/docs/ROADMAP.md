# SentinelML Core Operations Roadmap

SentinelML tracks high-performance security goals across three distinct releases.

---

## Phase v1.0.0: Core Kernel Observability & Tracing (Completed)
- **Unified eBPF Hook System**: Full kernel C bytecode compiling with Clang covering process lifecycles (`execve`), system calls filesystem verification (`openat2`), and outgoing socket tracing (`connect`).
- **Zero-Copy Shared Ringbuffer**: Real shared virtual memory buffers allocating lockless events to minimize CPU overhead.
- **Robust Rust Diagnostics Daemon**: Advanced Tokio userspace monitoring pipeline featuring Axum HTTP interfaces and Prometheus metric scrapers on Port 3000.
- **Dynamic YAML Rules Engine**: Dynamic hot-reload engine letting developers change rules configurations instantly on live clusters.

---

## Phase v2.0.0: Advanced GPU Telemetry and Orchestration (Q3 2026)
- **NVIDIA Hardware Telemetry Link**: Directly intercepting private PCIe graphic hardware registers over worker nodes in order to trace physical workloads GPU resources usage.
- **Ray & Kubeflow Workflows Native Integrations**: Provide native orchestrator bindings flagging dynamic actions in deep training workloads automatically.
- **Seccomp Dynamic Profiling**: Auto compile custom seccomp profiles based on active workload phases, restricting access dynamically.

---

## Phase v3.0.0: Distributed Federated AI Security (Q1 2027)
- **Federated Behaviors Clustering**: Collaborative model training where multiple cluster nodes train anomaly detection engines locally and share model weights privately.
- **Autonomous Isolation & Mitigation**: Auto deploy Kubernetes security contexts isolations (NetworkPolicy and pods termination rules) across clusters without requiring operators approvals.
