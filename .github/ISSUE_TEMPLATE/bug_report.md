---
name: "🐛 Bug Report"
about: Report a bug, trace leak, or compile failure in SentinelML
title: "[BUG] <Short, descriptive title>"
labels: ["bug", "triage"]
assignees: []
---

## 🐛 Bug Report

### Description
A clear and concise description of what the bug is, including any error messages, crashes, or unintended behaviors on the kernel or userspace side.

---

### 💻 Environment Details
Please provide the exact runtime details of the machine running SentinelML:
- **SentinelML Component(s)**: [eBPF Probes, Userspace Rust Daemon, React Dashboard, Helm Chart]
- **Linux Kernel Version**: `uname -r`
- **CPU Architecture**: [x86_64, aarch64]
- **Linux Distribution**: [Ubuntu 22.04 LTS, Debian 12, Rocky Linux 9, etc.]
- **Rust Toolchain Version**: `rustc --version`
- **Node/NPM Version** (if dashboard bug): `node --version && npm --version`
- **Kubernetes Version** (if running in K8s): `kubectl version`
- **NVIDIA GPU Driver & CUDA Version** (if GPU tracing issue): `nvidia-smi`

---

### 🕹️ Steps to Reproduce
Steps to reproduce the behavior:
1. Clone / compile SentinelML using `...`
2. Run daemon or deploy Helm charts with commands: `...`
3. Trigger target threat behavior or action: `...`
4. Observe the bug / program state crash.

---

### 🎯 Expected vs. Actual Behavior
- **Expected Behavior**: What you expected to happen of the program.
- **Actual Behavior**: What actually happened instead (include raw stack traces, panic outputs, or console outputs).

---

### 📜 Diagnostics & Log Outputs
Provide raw trace outputs, cargo compilation warnings, or console logs.

#### Kernel Tracing Logs (`bpftool` or `/sys/kernel/debug/tracing/trace_pipe`):
```text
<Paste raw kernel pipe log here>
```

#### Userspace Rust Daemon Logs:
```text
<Paste cargo run or daemon execution log here>
```

#### Dashboard UI Browser Console Logs (if applicable):
```text
<Paste browser inspector errors here>
```

---

### 🔍 Additional Context
Any other context, screenshots, or sample code snippets representing the issue. Did you verify bounds checking against the verifier locally?
