# SentinelML Threat Model & Security Framework

This document outlines the attacker assumptions, high-value assets, trust boundaries, attack paths, and mititative controls of Kubernetes Machine Learning (ML) execution clusters.

---

## 1. Scope, Assets & Trust Boundaries

The target environment is a Kubernetes cluster running dedicated machine learning GPU-equipped worker nodes.

### Trust Boundaries Layout:
- **Boundary 1 (External Public Network)**: The untrusted internet. Ingress layers, API proxies, public weights models portals.
- **Boundary 2 (Tenant Sandbox / Namespace)**: Individual users running training jobs (e.g. Kubeflow pipelines, Jupyter books).
- **Boundary 3 (Worker Nodes Host System OS)**: Host Linux Kernel, kernel tracing layers, physical devices (NVIDIA GPUs, SSD storage volumes).

```
   [ External Public Network ]
─────────────────────────────────────── Ingress / API Boundary
   [ Tenant Sandboxes (Namespaces) ]
─────────────────────────────────────── Container Runtime Boundary
   [ Worker Nodes / Kernel Space ]
       (eBPF Probes & SentinelML Daemon)
```

---

## 2. High-Value Intellectual Property Assets

1.  **AI Model Weights files**: The core values, representing millions of compute dollars (e.g., PyTorch `.pt`, Safetensors `.safetensors`).
2.  **Training Datasets**: Sensitive, proprietary records containing non-public customer details or medical data pipelines.
3.  **Physical GPU Hardware Resources**: Highly expensive compute units susceptible to mining hijack.

---

## 3. Targeted Threat Vectors & Attack Scenarios

### Threats Group A: Model Weight Exfiltration & Exfiltration

*   **Attacker Profile**: Competitor who gains low-privilege command execution inside an environment namespace.
*   **Vector**: Crawl local file directory mounts looking for compiled model files. Connect to public external storage links via custom curl payloads, streaming weights.
*   **Vulnerability**: Namespace security policies often let sandboxed applications resolve write operations on local directory stores without explicit checks.
*   **SentinelML Mitigations**: eBPF hooks monitor any `do_sys_openat2` or write functions targeting file folders containing weight matrices. If the running user is a non-authorized UID (e.g. interactive bash scripts run from compromised shells), SentinelML alerts on the exfiltration attempts instantly and kills process handles before files can stream.

---

### Threats Group B: GPU Jacking / Cryptojacking

*   **Attacker Profile**: Threat brokers looking to steal high-powered compute pools.
*   **Vector**: Inject and compile miners directly onto target systems executing model training jobs. Execute custom CUDA/NVIDIA operations targeting hardware clock registers.
*   **Vulnerability**: Traditional endpoint monitors are entirely blind to GPU execution profiles, since standard system audits focus solely on CPU cycles and filesystem actions.
*   **SentinelML Mitigations**: SentinelML resolves nvidia device access queues inside the kernel using custom trace attachment symbols (`nvidia_ioctl`). Mining patterns, sub-API requests, and anomalous GPU memory workloads match threat signatures instantly, allowing automated isolation before resource pools degrade.

---

### Threats Group C: Reverse Backdoor Shell Injection

*   **Attacker Profile**: Remote hackers finding compromised ingress endpoints.
*   **Vector**: Execute interactive reverse shell pipelines redirection paths.
*   **Vulnerability**: Standard runtime managers could miss commands like `sh` or `bash` since they could easily look like local system configurations or container builders.
*   **SentinelML Mitigations**: SentinelML traces socket connections using `sys_enter_connect`. If an interactive shell (`sh`, `bash`, `ash`) references file descriptors mapping to outbound networks, a Critical severity alert isolates the pod instantly using a generated Kubernetes NetworkPolicy.

---

## 4. Remediation Matrix & Control Validation

| Threat Reference | Core Security Hook | Mitigation Action | Check Protocol |
| :--- | :--- | :--- | :--- |
| **Model Weight Access Bypass** | `kprobe/do_sys_openat2` | Block and Quarantine | Validate UID permissions on workspace weights mounts |
| **GPU/CUDA Cryptojack** | `kprobe/nvidia_ioctl` | SIGKILL Process parent | Terminate mining commands matching hardware profiles |
| **Pod Container Escape** | `tp/syscalls/sys_enter_execve` | Container Isolation | Deny namespace overrides to host configurations |
| **Outbound Data Exfil** | `tp/syscalls/sys_enter_connect` | Network Policy Lock | Filter outgoing requests matching external IPs |
