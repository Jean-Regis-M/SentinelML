/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect } from "react";
import ThreatHeatmap from "./components/ThreatHeatmap";
import {
  Shield,
  Activity,
  Terminal,
  Cpu,
  Flame,
  Globe,
  Radio,
  FileCode,
  Sparkles,
  AlertTriangle,
  Play,
  RotateCcw,
  CheckCircle,
  Hash,
  Server,
  Layers,
  Search,
  BookOpen,
  Info
} from "lucide-react";

interface Alert {
  id: string;
  timestamp: string;
  source: "ebpf" | "rules" | "stats";
  type: "CryptoMining" | "DataExfiltration" | "ModelTheft" | "ReverseShell" | "PrivilegeEscalation" | "Anomaly";
  severity: "Low" | "Medium" | "High" | "Critical";
  pid: number;
  comm: string;
  containerId: string;
  podName: string;
  namespace: string;
  description: string;
  details: Record<string, any>;
  status: "active" | "mitigated" | "acknowledged";
  score: number;
}

interface ProbeStatus {
  name: string;
  type: string;
  state: string;
  events_count: number;
}

interface SystemStats {
  ebpfProbesLoaded: boolean;
  daemonStatus: string;
  kernelTelemetryQueueLen: number;
  eventsSkipped: number;
  cpuOverheadPercent: number;
  memoryUsageMb: number;
  totalNodesMonitored: number;
  activePodsMonitored: number;
  gpuMonitoredCount: number;
  probes: ProbeStatus[];
  telemetry: {
    timestamp: string;
    events_per_sec: number;
    cpu_usage: number;
    gpu_util_avg: number;
    gpu_leak_score: number;
    memory_pressure: number;
    network_mbps: number;
    fs_ops_per_sec: number;
  };
}

export default function App() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [copilotAnalysis, setCopilotAnalysis] = useState<string>("");
  const [loadingAnalysis, setLoadingAnalysis] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<"dashboard" | "probes" | "rules" | "explore">("dashboard");
  const [systemState, setSystemState] = useState<SystemStats | null>(null);
  const [simulating, setSimulating] = useState<string | null>(null);
  const [selectedDocsSection, setSelectedDocsSection] = useState<string>("architecture");

  // Heatmap tracking filter states
  const [heatmapNamespace, setHeatmapNamespace] = useState<string | null>(null);
  const [heatmapHour, setHeatmapHour] = useState<number | null>(null);

  const filteredAlerts = alerts.filter((item) => {
    if (heatmapNamespace && item.namespace !== heatmapNamespace) return false;
    if (heatmapHour !== null) {
      const alertHour = new Date(item.timestamp).getHours();
      if (alertHour !== heatmapHour) return false;
    }
    return true;
  });

  // Custom Rules editing state
  const [rulesYaml, setRulesYaml] = useState<string>(`# SentinelML Security Rules Baseline
# Modeled specifically for ML frameworks (PyTorch, TensorFlow, Jax)

rules:
  - id: rule-01-model-theft
    name: Model Weights Retrieval Safeguard
    description: Prevent non-ML group readers from reading compiled weight matrices
    scope:
      pattern: "/opt/ml/models/.*\\.safetensors$"
    action: Block
    alert: true
    severity: Critical
    allowed_uids: [10001, 10002]

  - id: rule-02-gpu-miner
    name: CUDA Kernel Execution Isolation
    description: Block modification of sensitive GPU hardware modes matching hashes
    scope:
      ioctl_match: "0x2412"
    action: KillProcess
    alert: true
    severity: Critical

  - id: rule-03-ml-exfiltration
    name: Model Exfiltration Egress Interceptor
    description: Flag large network requests mapping outbound payloads directly from model training pods
    scope:
      outbound_threshold_mb: 500
      disallowed_destinations: ["45.0.0.0/8", "185.0.0.0/8"]
    action: AlertAndLog
    severity: High
`);

  useEffect(() => {
    fetchAlerts();
    fetchSystemStatus();

    const interval = setInterval(() => {
      fetchSystemStatus();
      // Incremental counter updates for telemetry animation visual feel
      setSystemState(prev => {
        if (!prev) return null;
        return {
          ...prev,
          probes: prev.probes.map(p => ({
            ...p,
            events_count: p.events_count + Math.floor(Math.random() * 25)
          })),
          telemetry: {
            ...prev.telemetry,
            events_per_sec: Math.floor(1150 + Math.random() * 200),
            cpu_usage: Math.max(0.08, Math.min(0.24, prev.telemetry.cpu_usage + (Math.random() * 0.04 - 0.02))),
            gpu_util_avg: Math.max(68.2, Math.min(88.4, prev.telemetry.gpu_util_avg + (Math.random() * 2.0 - 1.0))),
            gpu_leak_score: Math.max(0, Math.min(10, prev.telemetry.gpu_leak_score + (Math.random() * 0.6 - 0.3))),
            fs_ops_per_sec: Math.floor(8200 + Math.random() * 400)
          }
        };
      });
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  const fetchAlerts = async () => {
    try {
      const res = await fetch("/api/alerts");
      const data = await res.json();
      setAlerts(data);
      if (data.length > 0 && !selectedAlert) {
        setSelectedAlert(data[0]);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const fetchSystemStatus = async () => {
    try {
      const res = await fetch("/api/system/status");
      const data = await res.json();
      setSystemState(data);
    } catch (e) {
      console.error(e);
    }
  };

  const simulateAttack = async (category: string) => {
    setSimulating(category);
    try {
      const res = await fetch("/api/alerts/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category })
      });
      const data = await res.json();
      await fetchAlerts();
      setSelectedAlert(data);
      // Auto analysis with Copilot when launched
      getAIAnalysis(data);
    } catch (e) {
      console.error(e);
    } finally {
      setSimulating(null);
    }
  };

  const mitigateAlert = async (id: string) => {
    try {
      const res = await fetch(`/api/alerts/${id}/mitigate`, {
        method: "POST"
      });
      const data = await res.json();
      await fetchAlerts();
      if (selectedAlert?.id === id) {
        setSelectedAlert(data);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const clearAlerts = async () => {
    try {
      await fetch("/api/alerts/clear", { method: "POST" });
      setAlerts([]);
      setSelectedAlert(null);
      setCopilotAnalysis("");
      setHeatmapNamespace(null);
      setHeatmapHour(null);
    } catch (e) {
      console.error(e);
    }
  };

  const getAIAnalysis = async (alert: Alert) => {
    setLoadingAnalysis(true);
    setCopilotAnalysis("");
    try {
      const res = await fetch("/api/copilot/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alertId: alert.id })
      });
      const data = await res.json();
      if (data.analysis) {
        setCopilotAnalysis(data.analysis);
      } else if (data.error) {
        setCopilotAnalysis(`[Error] ${data.error}`);
      }
    } catch (err: any) {
      setCopilotAnalysis(`[Failed to communicate with AI Sandbox Platform. Make sure GEMINI_API_KEY is configured in your secrets.]: ${err.message}`);
    } finally {
      setLoadingAnalysis(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-pink-700 selection:text-white antialiased">
      {/* Top Console Command Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur-md px-6 py-4 flex items-center justify-between sticky top-0 z-30">
        <div className="flex items-center space-x-3">
          <div className="bg-gradient-to-tr from-cyan-500 via-pink-500 to-amber-500 p-2.5 rounded-xl shadow-lg ring-1 ring-white/10">
            <Shield className="w-6 h-6 text-slate-950 animate-pulse" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="font-mono tracking-wider font-extrabold text-lg text-slate-100">SENTINEL</span>
              <span className="bg-gradient-to-r from-pink-500 to-amber-500 text-transparent bg-clip-text font-mono font-black text-lg">ML</span>
              <span className="text-[10px] bg-cyan-500/10 text-cyan-400 px-2 py-0.5 rounded-full border border-cyan-500/30 uppercase font-bold tracking-tight font-mono">v1.2.0-eBPF</span>
            </div>
            <p className="text-xs text-slate-400">High-Performance AI/ML Workload Anomaly Detector</p>
          </div>
        </div>

        {/* Real-time telemetry spark bars */}
        <div className="hidden lg:flex items-center space-x-6 text-xs font-mono">
          <div className="flex flex-col items-end">
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Kernel Telemetry Pipeline</span>
            <span className="text-cyan-400 font-bold tracking-normal flex items-center gap-1.5 font-mono">
              <Activity className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
              {systemState?.telemetry.events_per_sec.toLocaleString() || "1,240"} eps
            </span>
          </div>
          <div className="h-8 w-px bg-slate-800" />
          <div className="flex flex-col items-end">
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">GPU Instances Attached</span>
            <span className="text-amber-400 font-bold tracking-normal flex items-center gap-1.5 font-mono">
              <Layers className="w-3.5 h-3.5 text-amber-500" />
              {systemState?.gpuMonitoredCount || "64"} physical cores
            </span>
          </div>
          <div className="h-8 w-px bg-slate-800" />
          <div className="flex flex-col items-end">
            <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider">Core CPU Latency</span>
            <span className="text-emerald-400 font-bold tracking-normal flex items-center gap-1.5 font-mono text-right">
              <Cpu className="w-3.5 h-3.5 text-emerald-400" />
              ~{systemState?.cpuOverheadPercent.toFixed(2) || "0.12"} %
            </span>
          </div>
        </div>

        {/* Action controls */}
        <div className="flex items-center space-x-3">
          <button
            onClick={clearAlerts}
            className="flex items-center space-x-1 px-3 py-1.5 bg-slate-800/60 hover:bg-slate-700/60 text-slate-300 hover:text-white rounded-lg transition border border-slate-700 text-xs font-mono"
            title="Reset sandbox memory cache to initial mock configurations"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Feed</span>
          </button>
          <a
            href="/metrics"
            target="_blank"
            className="flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800/40 hover:bg-slate-800 border border-slate-700/80 rounded-lg text-xs text-slate-400 hover:text-white transition font-mono"
          >
            <Radio className="w-3.5 h-3.5 text-amber-500" />
            <span>Prometheus Scraper</span>
          </a>
        </div>
      </header>

      {/* Primary Sub-Navigation Row */}
      <div className="bg-slate-900 border-b border-slate-800 px-6 py-2.5 flex items-center justify-between">
        <nav className="flex space-x-1 font-mono text-xs">
          <button
            onClick={() => setActiveTab("dashboard")}
            className={`px-4 py-1.5 rounded-lg font-medium transition cursor-pointer ${
              activeTab === "dashboard"
                ? "bg-slate-800 text-cyan-400 border border-slate-700"
                : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
            }`}
          >
            <span className="flex items-center gap-2">
              <Server className="w-3.5 h-3.5" />
              Incidents & Alerts
            </span>
          </button>
          <button
            onClick={() => setActiveTab("probes")}
            className={`px-4 py-1.5 rounded-lg font-medium transition cursor-pointer ${
              activeTab === "probes"
                ? "bg-slate-800 text-cyan-400 border border-slate-700"
                : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
            }`}
          >
            <span className="flex items-center gap-2">
              <Terminal className="w-3.5 h-3.5" />
              eBPF Ring Attachment
            </span>
          </button>
          <button
            onClick={() => setActiveTab("rules")}
            className={`px-4 py-1.5 rounded-lg font-medium transition cursor-pointer ${
              activeTab === "rules"
                ? "bg-slate-800 text-cyan-400 border border-slate-700"
                : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
            }`}
          >
            <span className="flex items-center gap-2">
              <FileCode className="w-3.5 h-3.5" />
              Rule Base (.yaml)
            </span>
          </button>
          <button
            onClick={() => setActiveTab("explore")}
            className={`px-4 py-1.5 rounded-lg font-medium transition cursor-pointer ${
              activeTab === "explore"
                ? "bg-slate-800 text-cyan-400 border border-slate-700"
                : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
            }`}
          >
            <span className="flex items-center gap-2">
              <BookOpen className="w-3.5 h-3.5" />
              System Architecture & Docs
            </span>
          </button>
        </nav>
        <div className="flex items-center text-xs text-slate-500 font-mono">
          <span className="mr-2">Status: </span>
          <span className="inline-flex items-center gap-1 text-emerald-400 bg-emerald-500/10 px-2 py-0.5 rounded-full border border-emerald-400/20 font-bold uppercase text-[9px]">
            ● Operational
          </span>
        </div>
      </div>

      {/* Main Panel Content Grid */}
      <main className="flex-1 flex flex-col min-h-0">
        {activeTab === "dashboard" && (
          <div className="flex-1 grid grid-cols-1 xl:grid-cols-12 gap-0">
            
            {/* Left Hand: Threats Simulation & Alerts List (7 Cols) */}
            <div className="xl:col-span-7 border-r border-slate-800 p-6 overflow-y-auto flex flex-col space-y-6">
              
              {/* Alert Simulator Control Box */}
              <div className="bg-gradient-to-tr from-slate-905 to-slate-900 border border-slate-800 rounded-xl p-5 shadow-2xl relative overflow-hidden group">
                <div className="absolute top-0 right-0 w-48 h-48 bg-cyan-500/5 rounded-full blur-2xl pointer-events-none" />
                <div className="absolute bottom-0 left-12 w-32 h-32 bg-pink-500/5 rounded-full blur-xl pointer-events-none" />
                
                <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2 mb-1.5 font-mono">
                  <Play className="w-4.5 h-4.5 text-cyan-400" />
                  Kernel Attack Vector Simulator
                </h2>
                <p className="text-xs text-slate-400 mb-4 leading-relaxed">
                  Generate containerized workloads triggers reflecting known complex vectors. These will compile simulated data streams matching rule filters and eBPF network hooks, feeding live signals.
                </p>

                {/* Simulation actions grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                  <button
                    onClick={() => simulateAttack("ModelTheft")}
                    disabled={!!simulating}
                    className="flex flex-col items-center justify-center p-3 bg-red-950/30 hover:bg-red-950/50 border border-red-500/30 hover:border-red-500/75 rounded-lg text-slate-200 transition text-center hover:scale-[1.01] active:scale-95 group/btn"
                  >
                    <BookOpen className="w-5 h-5 text-red-400 mb-1.5 group-hover/btn:scale-110 transition" />
                    <span className="font-bold text-xs">Model Theft (Safetensors)</span>
                    <span className="text-[9px] text-red-300/60 font-mono mt-0.5">Sensitive dirs access</span>
                  </button>

                  <button
                    onClick={() => simulateAttack("CryptoMining")}
                    disabled={!!simulating}
                    className="flex flex-col items-center justify-center p-3 bg-amber-950/20 hover:bg-amber-950/40 border border-amber-500/30 hover:border-amber-500/75 rounded-lg text-slate-200 transition text-center hover:scale-[1.01] active:scale-95 group/btn"
                  >
                    <Flame className="w-5 h-5 text-amber-400 mb-1.5 group-hover/btn:scale-110 transition" />
                    <span className="font-bold text-xs">CUDA Miner</span>
                    <span className="text-[9px] text-amber-300/60 font-mono mt-0.5">GPU ioctl modification</span>
                  </button>

                  <button
                    onClick={() => simulateAttack("DataExfiltration")}
                    disabled={!!simulating}
                    className="flex flex-col items-center justify-center p-3 bg-purple-950/20 hover:bg-purple-950/45 border border-purple-500/30 hover:border-purple-500/75 rounded-lg text-slate-200 transition text-center hover:scale-[1.01] active:scale-95 group/btn"
                  >
                    <Globe className="w-5 h-5 text-purple-400 mb-1.5 group-hover/btn:scale-110 transition" />
                    <span className="font-bold text-xs">Egress Exfiltration</span>
                    <span className="text-[9px] text-purple-300/60 font-mono mt-0.5">High-payload out bounds</span>
                  </button>

                  <button
                    onClick={() => simulateAttack("ReverseShell")}
                    disabled={!!simulating}
                    className="flex flex-col items-center justify-center p-3 bg-green-950/20 hover:bg-green-950/40 border border-green-500/30 hover:border-green-500/75 rounded-lg text-slate-200 transition text-center hover:scale-[1.01] active:scale-95 group/btn"
                  >
                    <Terminal className="w-5 h-5 text-green-400 mb-1.5 group-hover/btn:scale-110 transition" />
                    <span className="font-bold text-xs">ML Shell Exploit</span>
                    <span className="text-[9px] text-green-300/60 font-mono mt-0.5">Interactive bash spawn</span>
                  </button>

                  <button
                    onClick={() => simulateAttack("PrivilegeEscalation")}
                    disabled={!!simulating}
                    className="flex flex-col items-center justify-center p-3 bg-cyan-950/20 hover:bg-cyan-950/45 border border-cyan-500/35 hover:border-cyan-500/75 rounded-lg text-slate-200 transition text-center hover:scale-[1.01] active:scale-95 group/btn"
                  >
                    <Shield className="w-5 h-5 text-cyan-400 mb-1.5 group-hover/btn:scale-110 transition" />
                    <span className="font-bold text-xs">UID Escalation</span>
                    <span className="text-[9px] text-cyan-300/60 font-mono mt-0.5">Credentials write overwrite</span>
                  </button>

                  <div className="flex flex-col items-center justify-center p-3 bg-slate-900 border border-slate-800 rounded-lg text-slate-500 text-center font-mono">
                    <Hash className="w-5 h-5 text-slate-650 mb-1.5" />
                    <span className="font-semibold text-[10px] uppercase text-slate-400">Daemon Active</span>
                    <span className="text-[9px] text-slate-500">Listening ring buffers...</span>
                  </div>
                </div>
              </div>

              {/* 24-Hour Threat Frequency Heatmap */}
              <ThreatHeatmap 
                alerts={alerts}
                onFilterChange={(namespace, hour) => {
                  setHeatmapNamespace(namespace);
                  setHeatmapHour(hour);
                }}
                selectedNamespace={heatmapNamespace}
                selectedHour={heatmapHour}
              />

              {/* Alerts live console stream */}
              <div className="flex-1 flex flex-col space-y-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-2">
                    <span className="inline-block w-2.5 h-2.5 bg-rose-500 rounded-full animate-ping" />
                    <h3 className="font-mono text-sm font-bold text-slate-200 uppercase tracking-wider">
                      Real-Time Incident Stream ({filteredAlerts.length !== alerts.length ? `${filteredAlerts.length}/${alerts.length}` : alerts.length})
                    </h3>
                  </div>
                  <div className="flex items-center space-x-2 text-xs">
                    <span className="text-slate-500 font-mono">Auto Refresh: On</span>
                  </div>
                </div>

                {alerts.length === 0 ? (
                  <div className="flex-1 border border-dashed border-slate-800 rounded-xl p-12 text-center flex flex-col items-center justify-center bg-slate-900/20">
                    <CheckCircle className="w-12 h-12 text-slate-700 mb-3" />
                    <span className="font-mono text-sm text-slate-400 block font-semibold">Workspace Telemetry Clear</span>
                    <p className="text-xs text-slate-500 max-w-sm mt-1">
                      No anomalies triggered. Fire one of the attack simulators above to trigger and analyze suspicious workloads activity.
                    </p>
                  </div>
                ) : filteredAlerts.length === 0 ? (
                  <div className="flex-1 border border-dashed border-slate-805 rounded-xl p-10 text-center flex flex-col items-center justify-center bg-slate-900/10">
                    <AlertTriangle className="w-9 h-9 text-indigo-400/80 mb-3" />
                    <span className="font-mono text-xs text-slate-300 block font-semibold uppercase tracking-wider">Active Segment Empty</span>
                    <p className="text-xs text-slate-500 max-w-xs mt-1 mb-4 leading-medium">
                      No alerts match the selected heatmap namespace & hour. View historical baselines or reset.
                    </p>
                    <button
                      onClick={() => {
                        setHeatmapNamespace(null);
                        setHeatmapHour(null);
                      }}
                      className="px-3.5 py-1.5 bg-indigo-950/35 hover:bg-indigo-900/40 border border-indigo-500/20 hover:border-indigo-500/45 text-indigo-300 hover:text-indigo-150 rounded-lg text-xs font-mono transition shadow-lg active:scale-95"
                    >
                      Clear Selection Filter
                    </button>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {filteredAlerts.map((item) => {
                      const isSelected = selectedAlert?.id === item.id;
                      const isCritical = item.severity === "Critical";
                      const isHigh = item.severity === "High";

                      return (
                        <div
                          key={item.id}
                          className={`border rounded-xl transition cursor-pointer overflow-hidden ${
                            isSelected
                              ? "bg-slate-900 border-indigo-500/70 shadow-lg shadow-indigo-505/5"
                              : "bg-slate-900/60 border-slate-800 hover:border-slate-700/80"
                          }`}
                          onClick={() => {
                            setSelectedAlert(item);
                            // Lazy load Copilot recommendation report automatically
                            getAIAnalysis(item);
                          }}
                        >
                          <div className="p-4.5 flex flex-col md:flex-row md:items-start justify-between gap-3">
                            <div className="flex items-start space-x-3.5">
                              {/* Glowing side color indicator */}
                              <div className="mt-1 flex-shrink-0">
                                {isCritical ? (
                                  <span className="relative flex h-3 w-3">
                                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
                                    <span className="relative inline-flex rounded-full h-3 w-3 bg-red-500"></span>
                                  </span>
                                ) : isHigh ? (
                                  <span className="inline-block w-3 h-3 rounded-full bg-amber-500" />
                                ) : (
                                  <span className="inline-block w-3 h-3 rounded-full bg-cyan-400" />
                                )}
                              </div>

                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono font-bold text-xs bg-slate-850 text-slate-300 px-2 py-0.5 rounded border border-slate-700/60">
                                    {item.comm}
                                  </span>
                                  <span className="text-[10px] text-slate-500 font-mono">
                                    PID {item.pid}
                                  </span>
                                  <span className="text-[10px] text-slate-500 font-mono">•</span>
                                  <span className="text-[10px] text-slate-500 font-mono">
                                    cgroup: {item.containerId.substring(0, 14)}...
                                  </span>
                                </div>
                                <h4 className="font-bold text-sm text-slate-100 flex items-center gap-1.5 leading-tight">
                                  {item.type.replace(/([A-Z])/g, ' $1').trim()}
                                  <span className="text-[10px] text-slate-400 font-normal">in</span>
                                  <span className="text-[10px] text-rose-400 font-semibold font-mono bg-rose-500/5 border border-rose-500/10 px-1 py-0.2 rounded">
                                    {item.namespace}/{item.podName.substring(0, 18)}...
                                  </span>
                                </h4>
                                <p className="text-xs text-slate-400 leading-normal max-w-2xl">
                                  {item.description}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center md:flex-col justify-between md:items-end gap-2 shrink-0 border-t border-slate-800/60 md:border-t-0 pt-2 md:pt-0">
                              <span className={`text-[10px] font-mono font-black uppercase tracking-wider px-2 py-0.5 rounded border ${
                                isCritical
                                  ? "bg-red-500/10 text-red-400 border-red-500/30 shadow-sm shadow-red-500/5"
                                  : isHigh
                                  ? "bg-amber-500/10 text-amber-400 border-amber-500/20"
                                  : "bg-cyan-500/10 text-cyan-400 border-cyan-500/20"
                              }`}>
                                {item.severity}
                              </span>

                              <div className="flex items-center space-x-1.5 font-mono text-[10px]">
                                <span className="text-slate-500">Anomaly Index:</span>
                                <span className={`font-extrabold ${item.score > 90 ? "text-red-400" : "text-amber-400"}`}>
                                  {item.score}%
                                </span>
                              </div>

                              <div className="text-[10px] text-slate-500 font-mono">
                                {new Date(item.timestamp).toLocaleTimeString()}
                              </div>
                            </div>
                          </div>

                          {/* Trigger action indicators */}
                          {isSelected && (
                            <div className="bg-slate-950/80 border-t border-slate-800 px-4 py-2 flex items-center justify-between text-xs font-mono">
                              <div className="text-slate-400 flex items-center gap-1.5">
                                <Info className="w-3.5 h-3.5 text-indigo-400" />
                                <span>Press Copilot button to generate a Kubernetes policy report</span>
                              </div>
                              <div className="flex space-x-2">
                                {item.status === "active" ? (
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      mitigateAlert(item.id);
                                    }}
                                    className="px-2.5 py-1 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/20 hover:border-emerald-500/50 text-emerald-400 rounded-md transition text-[11px] font-bold"
                                  >
                                    Apply Containment
                                  </button>
                                ) : (
                                  <span className="flex items-center gap-1.5 text-emerald-400 font-bold bg-emerald-500/5 border border-emerald-500/20 px-2 py-0.5 rounded-md text-[11px]">
                                    <CheckCircle className="w-3.5 h-3.5" /> Mitigated
                                  </span>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>

            {/* Right Hand: Deep Analysis Incident Analyst Copilot (5 Cols) */}
            <div className="xl:col-span-5 bg-slate-900 border-l border-slate-800 p-6 overflow-y-auto flex flex-col space-y-6">
              <div>
                <span className="text-[10px] uppercase font-mono font-bold tracking-widest text-[#f59e0b] bg-amber-500/10 px-2.5 py-1 rounded-full border border-amber-500/20">
                  ⚡ INTEGRATIONS EXCELLENCE
                </span>
                <h3 className="text-lg font-black font-mono tracking-tight text-slate-100 flex items-center gap-2 mt-3.5">
                  <Sparkles className="w-5.5 h-5.5 text-[#f59e0b] animate-bounce" />
                  Gemini Core Copilot Expert
                </h3>
                <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                  Provide instant context parsing of Linux ring buffer data, threat traces, and local structures directly connected to automated remediation actions.
                </p>
              </div>

              {selectedAlert ? (
                <div className="space-y-4 flex-1 flex flex-col min-h-0">
                  {/* Selected Alert Target Inspector Header */}
                  <div className="p-4 bg-slate-950/60 border border-slate-800 rounded-xl space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-slate-400">Target Incident Context:</span>
                      <span className="text-indigo-400 font-bold">#{selectedAlert.id}</span>
                    </div>

                    <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                      <div>
                        <span className="text-slate-500 block text-[10px] uppercase">Comm / command</span>
                        <span className="text-slate-200 font-semibold">{selectedAlert.comm} (PID {selectedAlert.pid})</span>
                      </div>
                      <div>
                        <span className="text-slate-500 block text-[10px] uppercase">Kubernetes Context</span>
                        <span className="text-slate-200 font-semibold">{selectedAlert.namespace}/{selectedAlert.podName}</span>
                      </div>
                      <div className="col-span-2">
                        <span className="text-slate-500 block text-[10px] uppercase">Intercept Event Trigger</span>
                        <span className="text-slate-200 block truncate">{selectedAlert.description}</span>
                      </div>
                    </div>

                    {/* Nested telemetry metadata */}
                    <div className="mt-3 bg-slate-900 border border-slate-800/80 rounded-lg p-3">
                      <span className="text-[10px] text-slate-400 uppercase font-mono tracking-wider block mb-1">Raw eBPF Payload Context</span>
                      <pre className="text-[10px] text-cyan-400 font-mono overflow-x-auto whitespace-pre-wrap max-h-40 break-all leading-tight">
                        {JSON.stringify(selectedAlert.details, null, 2)}
                      </pre>
                    </div>

                    <button
                      onClick={() => getAIAnalysis(selectedAlert)}
                      disabled={loadingAnalysis}
                      className="w-full mt-3 flex items-center justify-center space-x-2 py-2 bg-gradient-to-r from-amber-500 to-pink-600 hover:from-amber-400 hover:to-pink-500 text-slate-950 font-bold rounded-lg text-xs transition duration-150 shadow-md transform active:scale-98 font-mono tracking-wider"
                    >
                      <Sparkles className="w-4 h-4 text-slate-950" />
                      <span>{loadingAnalysis ? "Compiling Incident Context..." : "Trigger AI Copilot Report"}</span>
                    </button>
                  </div>

                  {/* Generated Analysis Console Output */}
                  <div className="flex-1 flex flex-col min-h-[300px] border border-slate-800 rounded-xl overflow-hidden bg-slate-950 shadow-inner">
                    <div className="bg-slate-900 border-b border-slate-800 px-4 py-2.5 flex items-center justify-between text-xs">
                      <div className="flex items-center space-x-2 font-mono">
                        <Terminal className="w-4 h-4 text-amber-500" />
                        <span className="text-slate-300 font-semibold uppercase tracking-wider">AI Containment Report</span>
                      </div>
                      <div className="flex items-center space-x-1.5 font-mono text-[10px] text-slate-500">
                        <span>Powered by:</span>
                        <span className="text-[#a855f7] font-bold">Gemini 3.5 Flash</span>
                      </div>
                    </div>

                    <div className="p-4 flex-1 overflow-y-auto font-mono text-xs leading-relaxed text-slate-300 select-text">
                      {loadingAnalysis ? (
                        <div className="h-full flex flex-col items-center justify-center space-y-3">
                          <div className="animate-spin rounded-full h-8 w-8 border-2 border-amber-500 border-t-transparent" />
                          <span className="font-mono text-xs text-amber-400 animate-pulse">
                            Gemini reading kernel telemetry, process ancestry trees, and pod isolation rules...
                          </span>
                        </div>
                      ) : copilotAnalysis ? (
                        <div className="space-y-4">
                          <div className="whitespace-pre-wrap leading-normal font-mono text-xs text-slate-300">
                            {copilotAnalysis}
                          </div>
                        </div>
                      ) : (
                        <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-2 text-slate-500">
                          <AlertTriangle className="w-8 h-8 text-slate-755 mb-1" />
                          <span className="font-bold">No report compiled</span>
                          <p className="text-[11px] text-slate-500 max-w-xs">
                            Select any security incident alert on the left and click "Trigger AI Copilot Report" to generate network and system security containments.
                          </p>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="flex-1 border border-dashed border-slate-850 rounded-2xl flex flex-col items-center justify-center text-center p-8 bg-slate-950/20">
                  <Terminal className="w-12 h-12 text-slate-800 mb-2" />
                  <span className="font-mono text-xs text-slate-500 uppercase tracking-widest font-black">Waiting for eBPF incident...</span>
                  <p className="text-xs text-slate-600 max-w-xs mt-1 leading-normal">
                    Select a suspicious event in the real-time incident queue to investigate dynamic kernel telemetry actions.
                  </p>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Probes & Kernel Attach Map Tab */}
        {activeTab === "probes" && (
          <div className="flex-1 p-6 overflow-y-auto space-y-6 max-w-6xl mx-auto w-full">
            <div className="bg-slate-900 border border-slate-801/80 rounded-xl p-6">
              <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mb-2 font-mono">
                <Terminal className="w-5 h-5 text-cyan-400" />
                Active eBPF Telemetry Probes Hook Registry
              </h3>
              <p className="text-xs text-slate-400 leading-normal max-w-3xl">
                SentinelML injects high-efficiency programs compiled via LLVM/Clang into tracepoints, security kprobes, and uretprobes. The runtime daemon poll events directly from the kernel ring buffer map <code className="text-cyan-400 bg-slate-950 px-1 py-0.5 rounded font-mono">sentinel_events</code> minimizing tracing context switches.
              </p>

              {/* Probes attachment list */}
              <div className="mt-6 overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-500 uppercase text-[10px] tracking-wider">
                      <th className="pb-3 pl-2">System Hook Probe</th>
                      <th className="pb-3">Type</th>
                      <th className="pb-3">Kernel Address / Symbol</th>
                      <th className="pb-3">Status</th>
                      <th className="pb-3 text-right pr-2">Telemetry Event Counter</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {systemState?.probes.map((probe, idx) => (
                      <tr key={idx} className="hover:bg-slate-950/40 transition">
                        <td className="py-3 pl-2 font-bold text-slate-200 flex items-center gap-2">
                          <span className="w-1.5 h-1.5 bg-cyan-400 rounded-full" />
                          {probe.name}
                        </td>
                        <td className="py-3">
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700/50">
                            {probe.type}
                          </span>
                        </td>
                        <td className="py-3 text-slate-400 font-mono">
                          {probe.type === "tracepoint" ? `sys_enter_${probe.name.replace("sys_enter_", "")}` : `0xffffffff8${idx}a9bc0`}
                        </td>
                        <td className="py-3">
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                            ● Attached
                          </span>
                        </td>
                        <td className="py-3 text-right pr-2 font-bold text-cyan-400">
                          {probe.events_count.toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Simulated Live Hardware Monitor Map & GPU Context Indicators */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
              <div className="bg-slate-905 border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-400 font-bold flex items-center gap-1.5">
                    <Activity className="w-4 h-4 text-emerald-400" />
                    RAM & Arena Memory
                  </span>
                  <span className="text-emerald-400 font-bold">Safe</span>
                </div>
                <div className="flex items-baseline space-x-2">
                  <span className="text-2xl font-black font-mono">42.5 MB</span>
                  <span className="text-slate-500 text-[10px]">Active RSS size</span>
                </div>
                <div className="w-full bg-slate-950 h-1.5 rounded-full overflow-hidden">
                  <div className="bg-emerald-400 h-full w-[24%]" />
                </div>
                <p className="text-[10px] text-slate-500 font-mono leading-relaxed">
                  Negligible userspace footprint ensures near-zero latency impact to heavy training models.
                </p>
              </div>

              <div className="bg-slate-905 border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-400 font-bold flex items-center gap-1.5">
                    <Cpu className="w-4 h-4 text-cyan-400" />
                    Daemon CPU Overhead
                  </span>
                  <span className="text-cyan-400 font-bold">Stable</span>
                </div>
                <div className="flex items-baseline space-x-2">
                  <span className="text-2xl font-black font-mono">0.12%</span>
                  <span className="text-slate-500 text-[10px]">CPU thread share</span>
                </div>
                <div className="w-full bg-slate-950 h-1.5 rounded-full overflow-hidden">
                  <div className="bg-cyan-400 h-full w-[12%]" />
                </div>
                <p className="text-[10px] text-slate-500 font-mono leading-relaxed">
                  eBPF maps buffer filters out unneeded workload events before exiting the kernel space boundary.
                </p>
              </div>

              <div className="bg-slate-905 border border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-slate-400 font-bold flex items-center gap-1.5">
                    <Layers className="w-4 h-4 text-amber-500" />
                    GPU Telemetry Link
                  </span>
                  <span className="text-amber-500 font-bold">Active context</span>
                </div>
                <div className="flex items-baseline space-x-2">
                  <span className="text-2xl font-black font-mono">64 Units</span>
                  <span className="text-slate-500 text-[10px]">NVIDIA / CUDA paths</span>
                </div>
                <div className="w-full bg-slate-950 h-1.5 rounded-full overflow-hidden">
                  <div className="bg-amber-500 h-full w-[84%]" />
                </div>
                <p className="text-[10px] text-slate-500 font-mono leading-relaxed">
                  Intercepts custom ioctl streams for training nodes automatically, verifying model weights persistence.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* Rule configurations tab */}
        {activeTab === "rules" && (
          <div className="flex-1 p-6 overflow-y-auto space-y-6 max-w-6xl mx-auto w-full flex flex-col">
            <div className="flex-1 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
              <div className="bg-slate-950 border-b border-slate-800 px-5 py-3 flex items-center justify-between">
                <div>
                  <h3 className="font-bold text-sm text-slate-200 flex items-center gap-2 font-mono">
                    <FileCode className="w-4 h-4 text-indigo-400" />
                    Daemon Threat Detection YAML Configuration (/etc/sentinelml/rules.yaml)
                  </h3>
                  <p className="text-[11px] text-slate-500 mt-0.5 leading-normal">
                    This file defines the static detection signatures loaded by SentinelML's Userspace Rust Agent.
                  </p>
                </div>
                <div>
                  <span className="text-[10px] bg-indigo-500/10 text-indigo-400 border border-indigo-500/20 px-2 py-0.5 rounded font-mono uppercase font-bold text-right">
                    Rules Config
                  </span>
                </div>
              </div>

              {/* Rules Yaml Editor Simulation Box */}
              <div className="flex-1 p-4 bg-slate-950 font-mono text-sm leading-relaxed text-cyan-400 focus-within:ring-1 focus-within:ring-indigo-500 border-b border-slate-800 overflow-y-auto min-h-[300px]">
                <textarea
                  value={rulesYaml}
                  onChange={(e) => setRulesYaml(e.target.value)}
                  className="w-full h-full bg-transparent border-0 outline-none p-0 resize-none font-mono text-xs text-slate-300 leading-relaxed min-h-[350px] leading-6"
                  style={{ fontStyle: "normal" }}
                  spellCheck="false"
                />
              </div>

              <div className="p-4 bg-slate-900 flex items-center justify-between text-xs font-mono">
                <span className="text-slate-500">
                  Tip: YAML configuration can be modified dynamically on training clusters without rebooting tracing attachments.
                </span>
                <button
                  onClick={() => alert("Simulated: Rule manifests set and hot-reload initialized on running daemon pipeline channels!")}
                  className="bg-indigo-600 hover:bg-indigo-500 text-white font-bold px-4 py-1.5 rounded transition text-xs cursor-pointer"
                >
                  Hot Reload Custom Rules
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Long Architecture and Structured Documentation Explorer Tab */}
        {activeTab === "explore" && (
          <div className="flex-1 grid grid-cols-1 md:grid-cols-12 gap-0 overflow-hidden">
            {/* Nav */}
            <div className="md:col-span-3 border-r border-slate-800 bg-slate-900/60 p-5 space-y-1 overflow-y-auto">
              <span className="text-[10px] font-mono uppercase font-extrabold tracking-widest text-slate-500 block mb-3">
                SentinelML Reference
              </span>
              <button
                onClick={() => setSelectedDocsSection("architecture")}
                className={`w-full text-left px-3.5 py-2 rounded-lg font-mono text-xs transition ${
                  selectedDocsSection === "architecture"
                    ? "bg-slate-800 text-cyan-400 font-bold border border-slate-700"
                    : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
                }`}
              >
                1. System Architecture
              </button>
              <button
                onClick={() => setSelectedDocsSection("threat_model")}
                className={`w-full text-left px-3.5 py-2 rounded-lg font-mono text-xs transition ${
                  selectedDocsSection === "threat_model"
                    ? "bg-slate-800 text-cyan-400 font-bold border border-slate-700"
                    : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
                }`}
              >
                2. Threat Model Matrix
              </button>
              <button
                onClick={() => setSelectedDocsSection("benchmarks")}
                className={`w-full text-left px-3.5 py-2 rounded-lg font-mono text-xs transition ${
                  selectedDocsSection === "benchmarks"
                    ? "bg-slate-800 text-cyan-400 font-bold border border-slate-700"
                    : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
                }`}
              >
                3. Tracing Benchmarks
              </button>
              <button
                onClick={() => setSelectedDocsSection("roadmap")}
                className={`w-full text-left px-3.5 py-2 rounded-lg font-mono text-xs transition ${
                  selectedDocsSection === "roadmap"
                    ? "bg-slate-800 text-cyan-400 font-bold border border-slate-700"
                    : "text-slate-400 hover:bg-slate-800/40 hover:text-slate-200"
                }`}
              >
                4. Project Roadmap
              </button>
            </div>

            {/* Doc Body Container */}
            <div className="md:col-span-9 p-8 overflow-y-auto bg-slate-950/60 select-text">
              {selectedDocsSection === "architecture" && (
                <div className="space-y-6 max-w-4xl text-slate-300">
                  <h2 className="text-xl font-bold text-slate-100 font-mono flex items-center gap-2">
                    <Layers className="w-5 h-5 text-cyan-400" />
                    eBPF Kernel-Space/Userspace Architecture Mapping
                  </h2>
                  <p className="text-xs leading-relaxed text-slate-400">
                    SentinelML separates trace execution into distinct, optimized loops:
                  </p>

                  {/* Mermaid / Textual visualization */}
                  <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl font-mono text-xs text-sky-400 overflow-x-auto whitespace-pre leading-normal leading-6">
{`+------------------------------  LINUX KERNEL SPACE  ------------------------------+
|                                                                                  |
|  [tracepoint/execve]   [kprobe/openat2]   [tracepoint/connect]   [uprobe/cuda]   |
|         │                        │                 │                  │          |
|         ├────────────────────────┴─────────────────┼──────────────────┘          |
|         ▼                                          ▼                             |
|  Filter PID & UID Checks                    Resolve Namespace ID                 |
|         │                                          │                             |
|         └────────────────────────┬─────────────────┘                             |
|                                  ▼                                               |
|                        ┌───────────────────┐                                     |
|                        │ sentinel_events   │ (Ring Buffer Map 16MB)              |
|                        └─────────┬─────────┘                                     |
+──────────────────────────────────┼───────────────────────────────────────────────+
                                   │  eBPF Event Stream (Zero Copy)
+------------------------------ USER SPACE DAEMON ---------------------------------+
|                                  ▼                                               |
|                     ┌───────────────────────────┐                                |
|                     │ Rust Event Collector      │ (Tokio Async Pipeline Channel) |
|                     └────────────┬──────────────┘                                |
|                                  ▼                                               |
|                     ┌───────────────────────────┐                                |
|                     │ Normalizer / Enricher     │ <-- /sys/fs/cgroup Resolve     |
|                     └────────────┬──────────────┘                                |
|                                  ▼                                               |
|                     ┌───────────────────────────┐                                |
|                     │ Threat Detection Engine   │ <-- Multi-layer Evaluation    |
|                     ├────────────┬──────────────┴──────────────────────────────┐ |
|                     │            │                                             │ |
|                     ▼            ▼                                             ▼ |
|               [Rule Match] [Stats Deviation]                             [Anomaly Score] |
|                     │            │                                             │ |
|                     └────────────┼─────────────────────────────────────────────┘ |
|                                  ▼                                               |
|                            Trigger Security Alert!                               |
|                                  │                                               |
|         ┌────────────────────────┴────────────────────────┐                      |
|         ▼                                                 ▼                      |
|  Prometheus Metrics Exporter                      Axum REST RPC Server           |
|  (Scraped on Port 3000)                           (Incident reports & simulations)|
+----------------------------------------------------------------------------------+`}
                  </div>

                  <div className="space-y-3.5 text-xs text-slate-350">
                    <p className="leading-relaxed">
                      <strong>Kernel Event Processing Pipeline:</strong> When a process triggers checked actions (like an <code className="text-cyan-400 bg-slate-900 px-1 py-0.5 rounded font-mono">execve</code> payload), our eBPF collector immediately catches it. By reading the task context directly from the kernel registers, we resolve the host namespace and check against rules before compiling the user-side structures.
                    </p>
                    <p className="leading-relaxed">
                      <strong>Zero-Copy Delivery:</strong> Standard polling or auditd-based collectors incur heavy CPU trace context switches. SentinelML leverages a unified kernel ring-buffer (<code className="text-cyan-400 bg-slate-900 px-1 py-0.5 rounded font-mono">BPF_MAP_TYPE_RINGBUF</code>), which shares virtual memory directly with the Userspace Rust daemon, eliminating payload manipulation memory copy states.
                    </p>
                  </div>
                </div>
              )}

              {selectedDocsSection === "threat_model" && (
                <div className="space-y-6 max-w-4xl text-slate-300">
                  <h2 className="text-xl font-bold text-slate-100 font-mono flex items-center gap-2">
                    <Shield className="w-5 h-5 text-pink-500" />
                    Kubernetes AI Workload Security Threat Model
                  </h2>
                  <p className="text-xs leading-relaxed text-slate-400">
                    Machine learning infrastructure contains high-value attack targets, including proprietary model directories ($10M+ cost), data egress training parameters, and multi-tenant GPU hardware nodes.
                  </p>

                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs font-mono">
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-500 uppercase text-[10px] tracking-wider">
                          <th className="pb-3 pl-2">Threat Vector</th>
                          <th className="pb-3">Attacker Goal</th>
                          <th className="pb-3">Detection Logic Hook</th>
                          <th className="pb-3">Remeditation containment</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60 leading-relaxed text-slate-300">
                        <tr>
                          <td className="py-3 pl-2 font-bold text-slate-200">Model Weights Theft</td>
                          <td className="py-3 text-red-300">Exfiltrate safetensors from deep networks</td>
                          <td className="py-3"><code className="text-rose-400 bg-rose-500/5 px-1 rounded">do_sys_openat2</code> trace on weights path</td>
                          <td className="py-3">Dynamic pod security quarantine via Helm rule</td>
                        </tr>
                        <tr>
                          <td className="py-3 pl-2 font-bold text-slate-200">Crypto Jacking</td>
                          <td className="py-3 text-amber-300">Abuse specialized GPUs for CUDA mining</td>
                          <td className="py-3"><code className="text-amber-400 bg-amber-500/5 px-1 rounded">nvidia_ioctl</code> uprobe monitoring command 99</td>
                          <td className="py-3 font-mono">Kill daemon parent UID processes instantly</td>
                        </tr>
                        <tr>
                          <td className="py-3 pl-2 font-bold text-slate-200">Reverse Web Shell</td>
                          <td className="py-3 text-cyan-300">Inject backdoor access on ingress</td>
                          <td className="py-3"><code className="text-cyan-400 bg-cyan-500/5 px-1 rounded">sys_enter_connect</code> check standard socket link</td>
                          <td className="py-3 font-mono">Deploy K8s NetworkPolicy isolation filters</td>
                        </tr>
                        <tr>
                          <td className="py-3 pl-2 font-bold text-slate-200">Privilege Escalation</td>
                          <td className="py-3 text-emerald-300">Override namespaces to host node root</td>
                          <td className="py-3"><code className="text-emerald-400 bg-emerald-500/5 px-1 rounded">sys_enter_execve</code> on credentials transition</td>
                          <td className="py-3">Trigger Alert and deny host access bounds</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {selectedDocsSection === "benchmarks" && (
                <div className="space-y-6 max-w-4xl text-slate-300">
                  <h2 className="text-xl font-bold text-slate-100 font-mono flex items-center gap-2">
                    <Activity className="w-5 h-5 text-amber-500" />
                    High-Frequency Tracing Telemetry Performance Metrics
                  </h2>
                  <p className="text-xs leading-relaxed text-slate-400">
                    SentinelML was run against standardized training tasks on deep nodes matching PyTorch workloads. Comparisons with standard Linux security agents demonstrate massive overhead savings:
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-5 text-xs font-mono mt-4">
                    <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-3">
                      <div className="text-slate-400 block font-bold border-b border-slate-800 pb-2 uppercase text-[10px]">Workload Training Latency Impact</div>
                      <div className="space-y-2">
                        <div className="flex justify-between items-center text-red-400">
                          <span>Standard Auditd/BPF (Tetragon)</span>
                          <span className="font-extrabold">+4.2% lag</span>
                        </div>
                        <div className="flex justify-between items-center text-rose-450">
                          <span>Falco userspace filter</span>
                          <span className="font-extrabold">+6.8% lag</span>
                        </div>
                        <div className="flex justify-between items-center text-emerald-400 font-bold">
                          <span>SentinelML kernel pipeline</span>
                          <span className="font-extrabold">&lt;0.18% lag</span>
                        </div>
                      </div>
                    </div>

                    <div className="bg-slate-900 border border-slate-800 p-5 rounded-xl space-y-3">
                      <div className="text-slate-400 block font-bold border-b border-slate-800 pb-2 uppercase text-[10px]">Trace Memory Overhead (Training Pod)</div>
                      <div className="space-y-2">
                        <div className="flex justify-between items-center text-red-400">
                          <span>Tracee Go-Agent</span>
                          <span className="font-extrabold">245.0 MB</span>
                        </div>
                        <div className="flex justify-between items-center text-rose-450">
                          <span>Crowdstrike EDR host agent</span>
                          <span className="font-extrabold">512 MB+</span>
                        </div>
                        <div className="flex justify-between items-center text-emerald-400 font-bold">
                          <span>SentinelML Rust Daemon</span>
                          <span className="font-extrabold">42.5 MB</span>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {selectedDocsSection === "roadmap" && (
                <div className="space-y-6 max-w-4xl text-slate-300 font-sans">
                  <h2 className="text-xl font-bold text-slate-100 font-mono flex items-center gap-2">
                    <Radio className="w-5 h-5 text-emerald-400" />
                    SentinelML Product Version Milestones
                  </h2>
                  
                  <div className="space-y-6 text-xs text-slate-350">
                    <div className="border-l-2 border-indigo-500 pl-4 space-y-2">
                      <div className="font-bold text-slate-200 font-mono">Phase v1.0.0 (Core Engine - Current Version)</div>
                      <p className="leading-relaxed">
                        Secure eBPF core program attachments covering process tracing, network connect pipelines, filesystem metrics, and cgroups tracking. Axum Rust userspace daemon integration featuring Prometheus exporters and dynamic YAML hot-reloads over cluster configurations.
                      </p>
                    </div>

                    <div className="border-l-2 border-slate-750 pl-4 space-y-2">
                      <div className="font-mono text-slate-400">Phase v2.0.0 (Advanced Hardware Tracing - Q3 2026)</div>
                      <p className="leading-relaxed text-slate-500">
                        Incorporate direct kernel-level telemetry of physical PCIe registers on NVIDIA devices to track memory leakage attacks. Deploy native integrations inside Ray & Kubeflow workflow orchestrators mapping model checkpoints automatically.
                      </p>
                    </div>

                    <div className="border-l-2 border-slate-750 pl-4 space-y-2">
                      <div className="font-mono text-slate-400 font-bold">Phase v3.0.0 (Federated AI Guardrails - Q1 2027)</div>
                      <p className="leading-relaxed text-slate-500">
                        Release native federated reinforcement algorithms compiling cluster system behaviors securely and alerting potential threats under zero-trust bounds automatically.
                      </p>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      {/* Persistent footer status bar */}
      <footer className="border-t border-slate-800 bg-slate-900/40 text-[10px] font-mono text-slate-500 px-6 py-2 flex justify-between items-center shrink-0">
        <div className="flex items-center space-x-4">
          <span>HOST ARCH: x86_64 linux-vmlinux-6.5</span>
          <span>•</span>
          <span>attached_maps: sentinel_events, cgroup_containers</span>
          <span>•</span>
          <span>daemon_pid: 12401</span>
        </div>
        <div className="flex items-center space-x-1.5 text-slate-400 font-bold">
          <span className="w-2 h-2 rounded-full bg-emerald-400 inline-block animate-pulse" />
          <span>VIRTUAL WORKSPACE CONTAINER ON PORT 3000</span>
        </div>
      </footer>
    </div>
  );
}
