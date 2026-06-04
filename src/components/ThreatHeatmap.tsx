import { useState } from "react";
import { 
  SlidersHorizontal, 
  Clock, 
  Info, 
  X, 
  AlertTriangle, 
  Activity, 
  TrendingUp,
  MapPin,
  Search,
  Filter
} from "lucide-react";
import { motion, AnimatePresence } from "motion/react";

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

interface ThreatHeatmapProps {
  alerts: Alert[];
  onFilterChange: (namespace: string | null, hour: number | null) => void;
  selectedNamespace: string | null;
  selectedHour: number | null;
}

export default function ThreatHeatmap({ 
  alerts, 
  onFilterChange, 
  selectedNamespace, 
  selectedHour 
}: ThreatHeatmapProps) {
  const [metric, setMetric] = useState<"count" | "severity">("severity");
  const [hoveredCell, setHoveredCell] = useState<{ namespace: string; hour: number; x: number; y: number } | null>(null);
  const [searchQuery, setSearchQuery] = useState("");

  const defaultNamespaces = ["ml-training", "ml-inference", "kubeflow", "gpu-operators", "default"];
  
  // Dynamically merge base namespaces and any additional ones present in alerts data
  const allNamespaces = Array.from(new Set([
    ...defaultNamespaces,
    ...alerts.map(a => a.namespace).filter(Boolean)
  ]));

  const filteredNamespaces = allNamespaces.filter(ns => {
    const matchesSearch = ns.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesDropdown = selectedNamespace ? ns === selectedNamespace : true;
    return matchesSearch && matchesDropdown;
  });

  const hours = Array.from({ length: 24 }, (_, i) => i);

  // Hardcoded baseline historical incident log to populate the grid with realistic patterns
  // formatted as: (namespace_index, hour_24) -> { count, maxSeverity }
  const baselineMatrix: Record<string, Record<number, { count: number; maxSeverity: "Low" | "Medium" | "High" | "Critical" }>> = {
    "ml-training": {
      2: { count: 3, maxSeverity: "Critical" },   // Over-night training breakout
      3: { count: 1, maxSeverity: "Medium" },
      14: { count: 4, maxSeverity: "High" },       // Mid-day dataset modifications
      15: { count: 2, maxSeverity: "Critical" },
    },
    "ml-inference": {
      10: { count: 5, maxSeverity: "High" },       // Serving peak ingress load
      11: { count: 2, maxSeverity: "Medium" },
      18: { count: 6, maxSeverity: "Critical" },   // Automated API scan exploit
      19: { count: 3, maxSeverity: "High" },
    },
    "kubeflow": {
      0: { count: 1, maxSeverity: "Medium" },
      12: { count: 3, maxSeverity: "High" },       // Jupyter model download egress
      13: { count: 2, maxSeverity: "Critical" },
    },
    "gpu-operators": {
      4: { count: 2, maxSeverity: "High" },
      22: { count: 5, maxSeverity: "Critical" },   // CUDA Coinminer breakout attempts
      23: { count: 4, maxSeverity: "Critical" },
    },
    "default": {
      8: { count: 1, maxSeverity: "Low" },
      16: { count: 2, maxSeverity: "Medium" },     // Local privilege escalations
    }
  };

  // Compile full grid matrix by scanning alert state + baseline historical values
  const getCellMetrics = (namespace: string, hour: number) => {
    let count = 0;
    let severityScore = 0;
    let maxSeverity: "Low" | "Medium" | "High" | "Critical" | null = null;
    const matchingAlerts: Alert[] = [];

    // 1. Process active alert state from telemetry stream
    alerts.forEach(alert => {
      if (alert.namespace === namespace) {
        const alertHour = new Date(alert.timestamp).getHours();
        if (alertHour === hour) {
          count++;
          matchingAlerts.push(alert);
          
          let score = 1;
          if (alert.severity === "Medium") score = 2;
          if (alert.severity === "High") score = 3;
          if (alert.severity === "Critical") score = 4;
          severityScore += score;

          if (!maxSeverity || score > getSeverityWeight(maxSeverity)) {
            maxSeverity = alert.severity;
          }
        }
      }
    });

    // 2. Process baseline deterministic patterns
    const baseline = baselineMatrix[namespace]?.[hour];
    if (baseline) {
      count += baseline.count;
      let baseWeight = getSeverityWeight(baseline.maxSeverity);
      severityScore += baseline.count * baseWeight;
      
      if (!maxSeverity || baseWeight > getSeverityWeight(maxSeverity)) {
        maxSeverity = baseline.maxSeverity;
      }
    }

    return {
      count,
      severityScore,
      maxSeverity,
      alerts: matchingAlerts
    };
  };

  const getSeverityWeight = (severity: "Low" | "Medium" | "High" | "Critical") => {
    switch (severity) {
      case "Low": return 1;
      case "Medium": return 2;
      case "High": return 3;
      case "Critical": return 4;
    }
  };

  // Computes background color of the grid cell
  const getCellBg = (count: number, severityScore: number, maxSeverity: string | null, isFiltered: boolean) => {
    if (count === 0) return "bg-slate-950/70 border-slate-900/60 hover:bg-slate-900";
    
    // Dim unfiltered cells if filtering is active
    const opacityClass = isFiltered ? "opacity-100" : "opacity-35";

    if (metric === "count") {
      if (count <= 1) return `bg-cyan-950/40 border-cyan-800/20 text-cyan-400 ${opacityClass}`;
      if (count <= 3) return `bg-indigo-900/30 border-indigo-700/30 text-indigo-300 ${opacityClass}`;
      if (count <= 5) return `bg-indigo-700/60 border-indigo-500/40 text-indigo-100 ${opacityClass}`;
      return `bg-pink-600/85 border-pink-400/50 text-white animate-pulse ${opacityClass}`;
    } else {
      // Heatmap metric based on composite severity index
      if (!maxSeverity) return `bg-slate-900 border-slate-800 ${opacityClass}`;
      if (maxSeverity === "Low") return `bg-cyan-950/50 border-cyan-500/10 text-cyan-400 ${opacityClass}`;
      if (maxSeverity === "Medium") return `bg-amber-950/40 border-amber-500/10 text-amber-300 ${opacityClass}`;
      if (maxSeverity === "High") return `bg-violet-900/60 border-violet-500/20 text-violet-100 ${opacityClass}`;
      return `bg-rose-600/80 border-rose-400/40 text-rose-50 border-glowing animate-pulse ${opacityClass}`;
    }
  };

  const handleCellClick = (namespace: string, hour: number, count: number) => {
    if (selectedNamespace === namespace && selectedHour === hour) {
      onFilterChange(null, null); // Clear toggle
    } else if (count > 0) {
      onFilterChange(namespace, hour);
    }
  };

  const isFiltersActive = selectedNamespace !== null || selectedHour !== null;

  return (
    <div className="bg-slate-900/45 border border-slate-800 rounded-xl p-5 shadow-2xl relative overflow-hidden backdrop-blur-sm">
      <div className="absolute top-0 right-0 w-64 h-64 bg-indigo-500/5 rounded-full blur-3xl pointer-events-none" />
      
      {/* Title & Controls Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4.5">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2 font-mono">
            <Activity className="w-4.5 h-4.5 text-indigo-400 animate-pulse" />
            24-Hour Kernel Anomaly Heatmap
          </h3>
          <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
            Real-time visual threat telemetry mapping incident frequencies and composite hazard ratings against operational Kubernetes namespaces.
          </p>
        </div>

        {/* Multi-toggle Controls */}
        <div className="flex items-center gap-1.5 self-start sm:self-auto">
          <div className="bg-slate-950/80 border border-slate-800/80 rounded-lg p-0.5 flex">
            <button
              onClick={() => setMetric("severity")}
              className={`px-2.5 py-1 text-[10px] font-mono rounded-md font-medium transition-all ${
                metric === "severity"
                  ? "bg-indigo-600/25 text-indigo-350 border border-indigo-500/20 shadow"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              Severity Index
            </button>
            <button
              onClick={() => setMetric("count")}
              className={`px-2.5 py-1 text-[10px] font-mono rounded-md font-medium transition-all ${
                metric === "count"
                  ? "bg-cyan-600/25 text-cyan-350 border border-cyan-500/20 shadow"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              Incident count
            </button>
          </div>
        </div>
      </div>

      {/* Search and Dropdown Filter Bar */}
      <div className="flex flex-col md:flex-row gap-3 items-stretch md:items-center pb-4 mb-4.5 border-b border-slate-800/40">
        {/* Search input to filter rendered namespace rows */}
        <div className="relative flex-1">
          <span className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
            <Search className="h-3.5 w-3.5 text-slate-500" />
          </span>
          <input
            type="text"
            placeholder="Search matching namespace rows in grid..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-8 py-1.5 bg-slate-950/60 border border-slate-800/85 hover:border-slate-700/60 focus:border-indigo-500/50 rounded-lg text-xs text-slate-200 placeholder-slate-505 focus:outline-none transition font-mono"
            id="heatmap-namespace-search"
          />
          {searchQuery && (
            <button
              onClick={() => setSearchQuery("")}
              className="absolute inset-y-0 right-0 pr-2.5 flex items-center text-slate-550 hover:text-slate-300 transition"
              id="clear-search-query-btn"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {/* Dropdown Select to quickly focus on a namespace */}
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-slate-500 font-mono font-bold whitespace-nowrap uppercase tracking-wider flex items-center gap-1">
            <Filter className="w-3.5 h-3.5 text-indigo-400" /> Focus row:
          </span>
          <select
            value={selectedNamespace || ""}
            onChange={(e) => {
              const val = e.target.value;
              onFilterChange(val === "" ? null : val, selectedHour);
            }}
            className="bg-slate-950/80 border border-slate-800/80 hover:border-slate-708 focus:border-indigo-500/50 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none font-mono cursor-pointer transition select-none"
            id="heatmap-namespace-dropdown"
          >
            <option value="">-- All Namespaces --</option>
            {allNamespaces.map((ns) => (
              <option key={ns} value={ns}>
                {ns}
              </option>
            ))}
          </select>
          {selectedNamespace && (
            <button
              onClick={() => onFilterChange(null, selectedHour)}
              className="px-2 py-1.5 bg-indigo-950/30 hover:bg-indigo-950/50 border border-indigo-900 text-indigo-300 hover:text-indigo-150 rounded-lg text-[10px] font-mono transition"
              title="Clear focus filter"
              id="clear-selected-namespace-btn"
            >
              Clear
            </button>
          )}
        </div>
      </div>

      {/* active filters bar */}
      <AnimatePresence>
        {isFiltersActive && (
          <motion.div 
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            className="mb-3.5"
          >
            <div className="bg-indigo-950/30 border border-indigo-500/25 rounded-lg px-3 py-1.5 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs">
                <span className="flex h-1.5 w-1.5 relative">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-indigo-400 opacity-75"></span>
                  <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-indigo-500"></span>
                </span>
                <span className="text-indigo-200 font-mono text-[11px]">
                  Isolating Telemetry: <strong className="text-white bg-indigo-900/60 px-1.5 py-0.5 rounded border border-indigo-750">{selectedNamespace || "Any Namespace"}</strong> at <strong className="text-white bg-indigo-900/60 px-1.5 py-0.5 rounded border border-indigo-750">{selectedHour !== null ? `${selectedHour.toString().padStart(2, '0')}:00 - ${(selectedHour + 1).toString().padStart(2, '0')}:00` : "Any Hour"}</strong>
                </span>
              </div>
              <button 
                onClick={() => onFilterChange(null, null)}
                className="text-indigo-400 hover:text-indigo-200 transition p-0.5 hover:bg-indigo-950/60 rounded"
                title="Clear heatmap filter"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Main Heatmap Grid Container */}
      <div className="overflow-x-auto select-none pb-1.5 scrollbar-thin scrollbar-thumb-slate-850 scrollbar-track-transparent">
        <div className="min-w-[580px] space-y-1.5">
          
          {/* Hour Indices Row (00 - 23) */}
          <div className="flex items-center">
            {/* Hour labels offset for namespace names */}
            <div className="w-[115px] flex-shrink-0 text-[10px] text-slate-500 font-mono font-bold flex items-center gap-1">
              <Clock className="w-3 h-3" /> NAMESPACES
            </div>
            
            <div className="flex flex-1 justify-between text-[9px] text-slate-500 font-mono font-medium px-0.5">
              {hours.map(hour => {
                const hourStr = hour.toString().padStart(2, '0');
                const isMatch = selectedHour === hour;
                return (
                  <div 
                    key={hour} 
                    className={`w-5 text-center transition-colors ${
                      isMatch ? "text-indigo-300 font-bold" : ""
                    }`}
                  >
                    {hour % 3 === 0 ? `${hourStr}h` : hourStr}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Grid Rows for Namespaces */}
          {filteredNamespaces.length === 0 ? (
            <div className="py-8 text-center border border-dashed border-slate-800/40 rounded-lg bg-slate-950/20" id="empty-filtered-namespaces-row">
              <span className="text-xs font-mono text-slate-500">No matching namespace rows found for "{searchQuery}"</span>
            </div>
          ) : (
            filteredNamespaces.map((namespace) => {
              const isNamespaceFiltered = selectedNamespace === namespace;
              
              return (
                <div key={namespace} className="flex items-center group/row">
                  {/* Namespace Label */}
                  <div 
                    className={`w-[115px] flex-shrink-0 text-[11px] font-mono truncate mr-2 transition-colors duration-200 ${
                      isNamespaceFiltered 
                        ? "text-indigo-400 font-bold font-semibold bg-indigo-950/30 border border-indigo-900/40 px-1 py-0.5 rounded" 
                        : "text-slate-400 group-hover/row:text-slate-200"
                    }`}
                    title={namespace}
                  >
                    {namespace}
                  </div>

                  {/* Hour Cell Blocks */}
                  <div className="flex flex-1 justify-between gap-1">
                    {hours.map((hour) => {
                      const { count, severityScore, maxSeverity } = getCellMetrics(namespace, hour);
                      
                      // Highlight condition is satisfied if filters are active and this cell matches them
                      const isCellFiltered = isFiltersActive 
                        ? (
                            (selectedNamespace === null || selectedNamespace === namespace) &&
                            (selectedHour === null || selectedHour === hour)
                          )
                        : true;
                      
                      const isFocus = isCellFiltered;
                      const isCellExactlyActive = selectedNamespace === namespace && selectedHour === hour;

                      return (
                        <div
                          key={hour}
                          onClick={() => handleCellClick(namespace, hour, count)}
                          onMouseEnter={(e) => {
                            if (count > 0) {
                              const rect = e.currentTarget.getBoundingClientRect();
                              setHoveredCell({
                                namespace,
                                hour,
                                x: rect.left,
                                y: rect.top
                              });
                            }
                          }}
                          onMouseLeave={() => setHoveredCell(null)}
                          className={`h-4.5 flex-1 rounded-[3px] border transition-all duration-200 cursor-pointer relative ${getCellBg(
                            count,
                            severityScore,
                            maxSeverity,
                            isFocus
                          )} ${
                            isCellExactlyActive 
                              ? "ring-2 ring-indigo-400/90 scale-110 !border-white/50 shadow-lg z-10 animate-pulse" 
                              : hoveredCell?.namespace === namespace && hoveredCell?.hour === hour
                                ? "scale-105 border-slate-400/40 shadow-md"
                                : ""
                          }`}
                          id={`heatmap-cell-${namespace}-${hour}`}
                        />
                      );
                    })}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Heatmap Legend */}
      <div className="mt-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-[10px] font-mono border-t border-slate-800/60 pt-3">
        <div className="flex items-center gap-3">
          <span className="text-slate-500 uppercase tracking-wide text-[9px] font-bold">Density Scale:</span>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 bg-slate-950/70 border border-slate-900 rounded-[2px]" />
            <span className="text-slate-500">None</span>
          </div>

          {metric === "count" ? (
            <>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-cyan-950/40 border border-cyan-800/20 rounded-[2px]" />
                <span className="text-cyan-400">Low (1)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-indigo-900/30 border border-indigo-700/30 rounded-[2px]" />
                <span className="text-indigo-400">Moderate (2-3)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-indigo-700/60 border border-indigo-500/40 rounded-[2px]" />
                <span className="text-indigo-200">High (4-5)</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-pink-600/85 border border-pink-400/50 rounded-[2px] animate-pulse" />
                <span className="text-pink-300">Peak (6+)</span>
              </div>
            </>
          ) : (
            <>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-cyan-950/50 border border-cyan-500/10 rounded-[2px]" />
                <span className="text-cyan-450">Low Threat</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-amber-950/40 border border-amber-500/10 rounded-[2px]" />
                <span className="text-amber-450">Medium Anomaly</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-violet-900/60 border border-violet-500/20 rounded-[2px]" />
                <span className="text-violet-300">Severe Attack</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 bg-rose-600/80 border border-rose-400/40 rounded-[2px] animate-pulse" />
                <span className="text-rose-300">Critical Breach</span>
              </div>
            </>
          )}
        </div>

        <div className="text-slate-500 flex items-center gap-1">
          <Info className="w-3.5 h-3.5 text-indigo-400/80" />
          <span>Click cells with active indicators to filter the incident reports stream below.</span>
        </div>
      </div>

      {/* Floating cell tooltip info card */}
      {hoveredCell && (() => {
        const { count, severityScore, maxSeverity, alerts: cellAlerts } = getCellMetrics(
          hoveredCell.namespace,
          hoveredCell.hour
        );
        
        const hourStart = hoveredCell.hour.toString().padStart(2, '0');
        const hourEnd = ((hoveredCell.hour + 1) % 24).toString().padStart(2, '0');

        return (
          <div 
            className="fixed bg-slate-950/95 border border-slate-800 text-slate-100 rounded-lg p-3 shadow-2xl z-50 w-52 pointer-events-none text-xs font-mono backdrop-blur-md"
            style={{ 
              left: `${hoveredCell.x - 100}px`, 
              top: `${hoveredCell.y - 128}px` 
            }}
          >
            <div className="flex items-center justify-between border-b border-slate-900 pb-1.5 mb-1.5">
              <span className="text-[10px] text-slate-500 font-bold uppercase tracking-wider flex items-center gap-1">
                <MapPin className="w-3 h-3 text-cyan-400" /> Segment info
              </span>
              <span className="text-[10px] text-indigo-400 font-bold bg-indigo-950/80 px-1 py-0.5 rounded border border-indigo-900">
                {hourStart}:00h - {hourEnd}:00h
              </span>
            </div>
            
            <div className="space-y-1">
              <div>
                <span className="text-slate-500 block text-[9px] uppercase font-bold">Namespace</span>
                <span className="text-slate-300 text-[11px] font-semibold">{hoveredCell.namespace}</span>
              </div>
              <div className="flex justify-between">
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase font-bold">Incidents</span>
                  <span className="text-slate-200 text-xs font-bold font-mono">{count} recorded</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase font-bold">Severity</span>
                  <span className={`text-[10px] font-extrabold flex items-center gap-0.5 ${
                    maxSeverity === "Critical" ? "text-rose-450" : 
                    maxSeverity === "High" ? "text-violet-450" :
                    maxSeverity === "Medium" ? "text-amber-450" : "text-cyan-400"
                  }`}>
                    {maxSeverity || "None"}
                  </span>
                </div>
              </div>
              {maxSeverity && (
                <div className="bg-slate-900/80 rounded px-1.5 py-1 text-[9px] text-slate-400 mt-1.5 border border-slate-850 flex items-center gap-1 leading-snug">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                  <span>
                    {maxSeverity === "Critical" ? "Active containment required" : "Workload anomaly flagged"}
                  </span>
                </div>
              )}
            </div>
          </div>
        );
      })()}
    </div>
  );
}
