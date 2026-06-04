/*
 * SentinelML Core eBPF instrumentation probes program.
 * Captures process lifecycle, filesystem actions, socket connects, and GPU contexts.
 * Dual License: GPL-2.0-only
 * © 2026 SentinelML Authors
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "sentinel_common.h"

char LICENSE[] SEC("license") = "GPL";

/*
 * Ring buffer map for event delivery to the userspace daemon
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024); /* 16MB ring buffer */
} sentinel_events SEC(".maps");

/*
 * Map to capture Container context based on cgroup structures
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64); /* cgroup_id */
    __type(value, char[64]); /* container_id string */
} cgroup_containers SEC(".maps");

/*
 * Helper routine to fill basic event metadata header
 */
static __always_inline void fill_event_header(struct event_header_t *h, __u32 type) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    
    h->timestamp_ns = bpf_ktime_get_ns();
    h->type = type;
    h->pid = pid_tgid >> 32;
    h->tgid = pid_tgid & 0xFFFFFFFF;
    h->uid = uid_gid & 0xFFFFFFFF;
    h->gid = uid_gid >> 32;
    
    bpf_get_current_comm(&h->comm, sizeof(h->comm));
    
    // Attempt tracking container ID via task's CSS cgroups path
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 cgroup_id = BPF_CORE_READ(task, cgroups, subsys[0], cgroup, kn, id);
    char *cid = bpf_map_lookup_elem(&cgroup_containers, &cgroup_id);
    if (cid) {
        bpf_probe_read_kernel_str(&h->container_id, sizeof(h->container_id), cid);
    } else {
        bpf_probe_read_kernel_str(&h->container_id, sizeof(h->container_id), "untracked-host");
    }
}

/*
 * 1. Process Telemetry: execve Intercept
 */
SEC("tp/syscalls/sys_enter_execve")
int trace_sys_execve(struct trace_event_raw_sys_enter *ctx) {
    struct process_exec_event_t *event;
    
    event = bpf_ringbuf_reserve(&sentinel_events, sizeof(*event), 0);
    if (!event) {
        return 0; // Drop event due to buffer pressure
    }
    
    fill_event_header(&event->header, EVENT_PROCESS_EXEC);
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *real_parent = BPF_CORE_READ(task, real_parent);
    event->parent_pid = BPF_CORE_READ(real_parent, tgid);
    
    // Extract binary path of execve argument
    const char *filename_ptr = (const char *)ctx->args[0];
    bpf_probe_read_user_str(&event->path, sizeof(event->path), filename_ptr);
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * 2. Filesystem Telemetry: openat intercept
 */
SEC("kprobe/do_sys_openat2")
int BPF_KPROBE(kprobe_sys_openat2, int dfd, const char *filename, struct open_how *how) {
    struct file_open_event_t *event;
    
    event = bpf_ringbuf_reserve(&sentinel_events, sizeof(*event), 0);
    if (!event) return 0;
    
    fill_event_header(&event->header, EVENT_FILE_OPEN);
    bpf_probe_read_user_str(&event->filepath, sizeof(event->filepath), filename);
    
    event->flags = BPF_CORE_READ(how, flags);
    event->mode = BPF_CORE_READ(how, mode);
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * 3. Network Telemetry: Socket Connection Request
 */
SEC("tp/syscalls/sys_enter_connect")
int trace_sys_connect(struct trace_event_raw_sys_enter *ctx) {
    struct network_connect_event_t *event;
    int sockfd = ctx->args[0];
    struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
    
    if (!uaddr) return 0;
    
    event = bpf_ringbuf_reserve(&sentinel_events, sizeof(*event), 0);
    if (!event) return 0;
    
    fill_event_header(&event->header, EVENT_NET_CONNECT);
    
    // Read address family
    bpf_probe_read_user(&event->family, sizeof(event->family), &uaddr->sa_family);
    
    if (event->family == AF_INET) {
        struct sockaddr_in in_addr;
        bpf_probe_read_user(&in_addr, sizeof(in_addr), uaddr);
        event->daddr = in_addr.sin_addr.s_addr;
        event->dport = bpf_ntohs(in_addr.sin_port);
    }
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/*
 * 4. GPU Workload Telemetry (NVIDIA / CUDA ioctl intercept)
 * We attach a uprobe to nvidia kernel interface driver files to monitor CUDA API usage.
 */
SEC("kprobe/nvidia_ioctl")
int BPF_KPROBE(kprobe_nvidia_ioctl, struct inode *inode, struct file *file, unsigned int cmd, unsigned long arg) {
    struct gpu_ioctl_event_t *event;
    
    event = bpf_ringbuf_reserve(&sentinel_events, sizeof(*event), 0);
    if (!event) return 0;
    
    fill_event_header(&event->header, EVENT_GPU_IOCTL);
    event->ioctl_nr = cmd;
    event->context_id = (unsigned long)file;
    event->api_command = cmd & 0xFF; // Sub-API commands
    event->memory_allocated = 0; // Resolved userspace-side
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}
