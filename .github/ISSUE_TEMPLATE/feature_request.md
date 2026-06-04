---
name: "🚀 Feature Request"
about: Propose a new eBPF probe, Rust daemon module, or dashboard view for SentinelML
title: "[FEAT] <Short, descriptive title of feature>"
labels: ["enhancement", "proposal"]
assignees: []
---

## 🚀 Feature Request

### 🎯 Problem Statement
Are you experiencing limitations or proposing an advancement to cloud-native ML security? Please describe the issue clearly. (e.g. *"I am attempting to trace illegal system calls on custom PyTorch Triton runtimes, but our kprobes do not capture..."*)

---

### 💡 Proposed Solution
Describe the solution or feature you would like to see implemented. Specify which subsystem it impacts:
- [ ] **Kernel eBPF Space** (New C probes, helper routines, or syscall interceptions)
- [ ] **Userspace Rust Daemon** (New cgroup decoders, anomaly scoring metrics, or telemetry exporters)
- [ ] **Operator Web UI** (New React visualizations, Heatmap grids, filter options, or Gemini prompt workflows)
- [ ] **Helm & Kubernetes Deployments** (New daemon config overrides or security constraints)

Identify potential implementation coordinates. (e.g., *"We can attach a new fentry probe to GPU scheduling interfaces inside sentinel_bpf.c..."*)

---

### 🔄 Target Environment Use Cases
Describe how users would benefit or utilize this feature under heavy training pipeline environments:
- What workload scale is targeted? (e.g. 500+ H100 Node Cluster, Single Workstation)
- What model formats are protected? (e.g., safetensors, GGUF, pytorch binaries)

---

### 🚀 Performance & Memory Impact Analysis
Since SentinelML strives for near-zero runtime latency (+0.12% lag baseline), please estimate the potential overhead:
- **Estimated Agent Footprint**: (e.g. additional memory byte count, CPU wait cycles)
- **Shared Memory Overhead**: Will this require extending the `sentinel_events` ringbuffer sizing?

---

### 📋 Alternative Designs / Temporary Workarounds
List any workarounds, alternative solutions, or third-party tracking software (e.g., Falco, Auditd) you've tried or considered.

---

### 🔍 Additional Technical Context
Add any architectural draft illustrations, links to Linux kernel mailing lists, or specifications of hardware APIs (NVIDIA Driver metrics, etc.) that can aid in building the features.
