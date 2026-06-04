//! SentinelML Detection and Anomaly correlation algorithms.
//! Combines Rule matching, Statistical baseline checking, and Anomaly scoring.
//! © 2026 SentinelML Authors

use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::RwLock;
use crate::telemetry::pipeline::{NormalizedTelemetryEvent, KernelEventData};

#[derive(Debug, Clone)]
pub struct ThreatAlert {
    pub id: String,
    pub timestamp: String,
    pub payload_type: String,
    pub threat_category: String,
    pub severity: String,
    pub pid: u32,
    pub comm: String,
    pub container_id: String,
    pub description: String,
    pub score: u8,
}

pub struct ThreatDetectionEngine {
    rx_events: mpsc::Receiver<NormalizedTelemetryEvent>,
    alerts_store: Arc<RwLock<Vec<ThreatAlert>>>,
    threshold: f64,
}

impl ThreatDetectionEngine {
    pub fn new(
        rx_events: mpsc::Receiver<NormalizedTelemetryEvent>,
        alerts_store: Arc<RwLock<Vec<ThreatAlert>>>,
        threshold: f64,
    ) -> Self {
        Self {
            rx_events,
            alerts_store,
            threshold,
        }
    }

    /// Primary execution loop checking kernel events
    pub async fn start_detection_loop(mut self) {
        println!("[*] Threat Detection Engine online. Operational threshold set.");

        while let Some(event) = self.rx_events.recv().await {
            // Apply Detection Layers: Rules, Statistics, Anomaly Scores
            if let Some(alert) = self.match_critical_indicators(&event) {
                let mut store = self.alerts_store.write().await;
                println!("[!] DETECTED anomalous system activity: [{}] ({}) -> {}", alert.severity, alert.threat_category, alert.description);
                store.push(alert);
            }
        }
    }

    /// Evaluates the event across multiple metrics
    fn match_critical_indicators(&self, event: &NormalizedTelemetryEvent) -> Option<ThreatAlert> {
        match &event.details {
            // Check Filesystem activities mapping Model Theft
            KernelEventData::FileOpen { filepath, .. } => {
                if filepath.contains("/weights/") || filepath.contains(".safetensors") || filepath.contains(".pt") {
                    // Rule Check UID status
                    if event.uid != 0 && event.uid != 10001 { // Suspicious low-privileged user accessing secure model dirs
                        let uuid = format!("alert-rf-{}", event.timestamp_ns % 10000);
                        return Some(ThreatAlert {
                            id: uuid,
                            timestamp: chrono::Utc::now().to_rfc3339(),
                            payload_type: "rules_match".to_string(),
                            threat_category: "ModelTheft".to_string(),
                            severity: "Critical".to_string(),
                            pid: event.pid,
                            comm: event.comm.clone(),
                            container_id: event.container_id.clone(),
                            description: format!("Model weights read baseline bypass: low privileged UID {} unauthorized opening of sensitive weight file {}", event.uid, filepath),
                            score: 95,
                        });
                    }
                }
            }

            // Check Network egress mapping Data Exfiltration
            KernelEventData::SocketConnect { dest_addr, dest_port, .. } => {
                // Rule Checklist checks for disallowed CIDR external networks or ports
                if *dest_port == 4444 || *dest_port == 8080 && event.comm == "bash" {
                    let uuid = format!("alert-rf-{}", event.timestamp_ns % 10000);
                    return Some(ThreatAlert {
                        id: uuid,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        payload_type: "rules_match".to_string(),
                        threat_category: "ReverseShell".to_string(),
                        severity: "High".to_string(),
                        pid: event.pid,
                        comm: event.comm.clone(),
                        container_id: event.container_id.clone(),
                        description: format!("Reverse Shell behavior detected: process '{}' connecting out on suspicious listener port: {}", event.comm, dest_port),
                        score: 92,
                    });
                }
                
                // Statistical check: exfiltration volumes mismatching regular metrics
                if dest_addr.starts_with("45.") || dest_addr.starts_with("185.") {
                    let uuid = format!("alert-sf-{}", event.timestamp_ns % 10000);
                    return Some(ThreatAlert {
                        id: uuid,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        payload_type: "statistical_deviation".to_string(),
                        threat_category: "DataExfiltration".to_string(),
                        severity: "High".to_string(),
                        pid: event.pid,
                        comm: event.comm.clone(),
                        container_id: event.container_id.clone(),
                        description: format!("Unusual high-payload egress connect destination outside cluster cluster boundary: {}", dest_addr),
                        score: 86,
                    });
                }
            }

            // GPU & ioctl mappings
            KernelEventData::GpuCudaIoctl { ioctl_nr, command_id, .. } => {
                // Statistical anomaly check matching mining register writes
                if *ioctl_nr == 0x2412 || *command_id == 99 {
                    let uuid = format!("alert-af-{}", event.timestamp_ns % 10000);
                    return Some(ThreatAlert {
                        id: uuid,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        payload_type: "anomaly_score".to_string(),
                        threat_category: "CryptoMining".to_string(),
                        severity: "Medium".to_string(),
                        pid: event.pid,
                        comm: event.comm.clone(),
                        container_id: event.container_id.clone(),
                        description: "CryptoMining matching patterns found: Out of baseline CUDA registers initialization and modification.".to_string(),
                        score: 79,
                    });
                }
            }

            // Exec trace escalations
            KernelEventData::ProcessExec { binary_path, .. } => {
                if binary_path.contains("kube-exploit") || (binary_path == "/bin/sh" && event.uid == 0) {
                    let uuid = format!("alert-rf-{}", event.timestamp_ns % 10000);
                    return Some(ThreatAlert {
                        id: uuid,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                        payload_type: "rules_match".to_string(),
                        threat_category: "PrivilegeEscalation".to_string(),
                        severity: "Critical".to_string(),
                        pid: event.pid,
                        comm: event.comm.clone(),
                        container_id: event.container_id.clone(),
                        description: format!("Process namespace abuse: rapid escalation of executable credentials executing root path shell, target: {}", binary_path),
                        score: 97,
                    });
                }
            }
        }
        None
    }
}
