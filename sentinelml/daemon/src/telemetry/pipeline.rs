//! SentinelML kernel telemetry pipeline & cgroup parser module.
//! Translates raw ringbuf formats into typed memory-safe Rust representations.
//! © 2026 SentinelML Authors

use tokio::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub enum KernelEventData {
    ProcessExec {
        parent_pid: u32,
        binary_path: String,
    },
    FileOpen {
        filepath: String,
        flags: u32,
        mode: u32,
    },
    SocketConnect {
        source_addr: String,
        dest_addr: String,
        dest_port: u16,
    },
    GpuCudaIoctl {
        ioctl_nr: u64,
        context_id: u64,
        command_id: u32,
    },
}

#[derive(Debug, Clone)]
pub struct NormalizedTelemetryEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub container_id: String,
    pub details: KernelEventData,
}

pub struct TelemetryPipeline {
    tx: mpsc::Sender<NormalizedTelemetryEvent>,
}

impl TelemetryPipeline {
    pub fn new(tx: mpsc::Sender<NormalizedTelemetryEvent>) -> Self {
        Self { tx }
    }

    /// Run virtual ring buffer feeder. Simulates high-rate kernel event inputs
    /// for offline environments of host-agnostic deployments when running containerized.
    pub async fn run_virtual_ring_buffer(&self) -> Result<(), std::io::Error> {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(150));
        
        loop {
            interval.tick().await;
            
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64;

            // Generate some typical background system activities
            let event = NormalizedTelemetryEvent {
                timestamp_ns: now_ns,
                pid: 184200 + (now_ns % 50) as u32,
                tgid: 184200,
                uid: 1000,
                gid: 1000,
                comm: "python3".to_string(),
                container_id: "cri-o://d9fca31b46a911eb85e00242ac110002".to_string(),
                details: KernelEventData::FileOpen {
                    filepath: "/opt/ml/training/checkpoint.pt".to_string(),
                    flags: 0o0, // O_RDONLY
                    mode: 0,
                },
            };

            if self.tx.send(event).await.is_err() {
                break; // main channel closed
            }
        }
        Ok(())
    }

    /// Resolves the pod metadata and kubernetes details under /sys/fs/cgroup system layers
    pub fn parse_cgroup_container_id(&self, cgroup_path: &str) -> Option<String> {
        // Look for typical container runtime namespaces (cri-o, docker, containerd, kubepods)
        if cgroup_path.contains("cri-o-") {
            cgroup_path.split("cri-o-").nth(1).map(|id| id.replace(".scope", ""))
        } else if cgroup_path.contains("docker-") {
            cgroup_path.split("docker-").nth(1).map(|id| id.replace(".scope", ""))
        } else if cgroup_path.contains("containerd-") {
            cgroup_path.split("containerd-").nth(1).map(|id| id.replace(".scope", ""))
        } else {
            None
        }
    }
}
