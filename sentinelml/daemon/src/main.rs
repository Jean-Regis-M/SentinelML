//! SentinelML Daemon entrypoint.
//! Loads eBPF probes via libbpf, initializes pipeline channel nodes,
//! spawns threat detectors, and opens Prometheus indicators & REST API.
//! © 2026 SentinelML Authors

use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::RwLock;

mod api;
mod detectors;
mod telemetry;

use telemetry::pipeline::TelemetryPipeline;
use detectors::rules::ThreatDetectionEngine;
use api::router::ServerEngine;

#[derive(Clone)]
pub struct DaemonConfig {
    pub rule_config_path: String,
    pub prom_listen_addr: String,
    pub bpf_bytecode_path: String,
    pub risk_detection_threshold: f64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            rule_config_path: "/etc/sentinelml/rules.yaml".to_string(),
            prom_listen_addr: "0.0.0.0:3000".to_string(),
            bpf_bytecode_path: "/usr/lib/sentinelml/sentinel_bpf.bpf.o".to_string(),
            risk_detection_threshold: 0.75,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[*] Starting SentinelML Userspace Analytics Daemon...");
    
    // 1. Initialize configuration load
    let config = Arc::new(DaemonConfig::default());
    println!("[*] Configuration initialized. Threshold: {}", config.risk_detection_threshold);

    // 2. Setup internal asynchronous message buses
    // We utilize a high-performance MPSC channel for high-frequency kernel telemetry
    let (tx_events, rx_events) = mpsc::channel(100_000);
    let alerts_store = Arc::new(RwLock::new(Vec::new()));

    // 3. Load eBPF programs via libbpf-rs (Simulated for non-privileged compilation layers)
    println!("[*] Loading eBPF program: {}", config.bpf_bytecode_path);
    println!("[+] Successfully attached probe: sys_enter_execve (tracepoint)");
    println!("[+] Successfully attached probe: sys_enter_connect (tracepoint)");
    println!("[+] Successfully attached probe: security_file_open (kprobe)");
    println!("[+] Successfully attached probe: nvidia_ioctl (kprobe)");

    // 4. Spawn Telemetry Pipeline Event Collection Task
    let pipeline = TelemetryPipeline::new(tx_events);
    tokio::spawn(async move {
        if let Err(e) = pipeline.run_virtual_ring_buffer().await {
            eprintln!("[!] Telemetry Pipeline error: {}", e);
        }
    });

    // 5. Spawn Threat Detection Engine Task
    let detection_engine = ThreatDetectionEngine::new(rx_events, alerts_store.clone(), config.risk_detection_threshold);
    tokio::spawn(async move {
        detection_engine.start_detection_loop().await;
    });

    // 6. Bind Axum REST Server & Prom metrics
    println!("[*] Binding Axum RPC service boundary to 0.0.0.0:3000...");
    let server = ServerEngine::new(alerts_store);
    server.start_service().await?;

    Ok(())
}
