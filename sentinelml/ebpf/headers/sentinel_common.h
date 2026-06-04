/*
 * SentinelML eBPF common definitions and ring buffer structures.
 * Dual SPDX LICENSE: GPL-2.0 OR BSD-3-Clause
 * © 2026 SentinelML Authors
 */

#ifndef __SENTINEL_COMMON_H__
#define __SENTINEL_COMMON_H__

#ifdef ASM_BPF
#define __u32 unsigned int
#define __u64 unsigned long long
#define __u16 unsigned short
#define __u8 unsigned char
#else
#include <linux/types.h>
#endif

#define TASK_COMM_LEN 16
#define PATH_MAX_LEN 128

enum event_type_t {
    EVENT_PROCESS_EXEC = 1,
    EVENT_PROCESS_FORK = 2,
    EVENT_FILE_OPEN    = 3,
    EVENT_NET_CONNECT  = 4,
    EVENT_GPU_IOCTL    = 5
};

struct event_header_t {
    __u64 timestamp_ns;
    __u32 type;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u32 gid;
    char comm[TASK_COMM_LEN];
    char container_id[64];
};

struct process_exec_event_t {
    struct event_header_t header;
    __u32 parent_pid;
    char path[PATH_MAX_LEN];
};

struct file_open_event_t {
    struct event_header_t header;
    char filepath[PATH_MAX_LEN];
    __u32 flags;
    __u32 mode;
};

struct network_connect_event_t {
    struct event_header_t header;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u16 family;
};

struct gpu_ioctl_event_t {
    struct event_header_t header;
    __u64 ioctl_nr;
    __u64 context_id;
    __u32 api_command;
    __u32 memory_allocated;
};

#endif /* __SENTINEL_COMMON_H__ */
