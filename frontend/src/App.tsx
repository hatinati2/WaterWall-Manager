import { ChangeEvent, FormEvent, useEffect, useMemo, useRef, useState } from "react";
import CoreRuntimePanel from "./CoreRuntimePanel";
import ModularTunnelBuilder from "./ModularTunnelBuilder";
import LocalProxyBuilder from "./LocalProxyBuilder";
import VlessTunnelBuilder from "./VlessTunnelBuilder";
import VmessTunnelBuilder from "./VmessTunnelBuilder";
import TrojanTunnelBuilder from "./TrojanTunnelBuilder";
import HttpWebSocketTunnelBuilder from "./HttpWebSocketTunnelBuilder";
import DatagramTunnelBuilder from "./DatagramTunnelBuilder";
import RtmpTunnelBuilder from "./RtmpTunnelBuilder";
import ReverseTunnelBuilder from "./ReverseTunnelBuilder";
import MultiPathTunnelBuilder from "./MultiPathTunnelBuilder";
import HalfDuplexTunnelBuilder from "./HalfDuplexTunnelBuilder";
import WireGuardTunnelBuilder from "./WireGuardTunnelBuilder";
import PacketAdapterRouterBuilder from "./PacketAdapterRouterBuilder";
import AdvancedGraphEditor from "./AdvancedGraphEditor";
import MultiTunnelDeployment from "./MultiTunnelDeployment";
import {
  Activity, AlertTriangle, ArrowRight, Blocks, Cable, CheckCircle2, CircleHelp, Clock3, Copy, Cpu, Database,
  FileDown, FileSearch, FileUp, Fingerprint, GitBranch, Globe, KeyRound, LockKeyhole, Network, RefreshCw, Server, ShieldCheck,
  TerminalSquare, XCircle, SlidersHorizontal, LogOut
} from "lucide-react";

type TunnelFamilyChoice = "tcp-stream" | "proxy" | "datagram" | "network" | "custom";

type Health = {
  status: string;
  service: string;
  version: string;
  stage: string;
};

type RuntimeProbeResult = {
  status: string;
  platform: { system: string; machine: string; python_platform: string };
  binary: {
    path?: string;
    configured_or_candidate_path?: string;
    size_bytes?: number;
    mode?: string;
    owner_uid?: number;
  } | null;
  probe: {
    status: string;
    attempted: boolean;
    exit_code: number | null;
    version: string | null;
    duration_ms: number;
    message: string;
  };
  capabilities: Record<string, string>;
  runtime_validation: { available: boolean; reason: string };
  errors: Array<{ code: string; message: string }>;
  warnings: string[];
};

type RuntimeServiceSummary = {
  unit: string | null;
  description?: string;
  load_state?: string;
  active_state?: string;
  sub_state?: string;
  unit_file_state?: string;
  fragment_path?: string | null;
  template?: {
    kind: "template" | "instance";
    template_unit: string;
    instance_name: string | null;
    fragment_is_template: boolean;
  } | null;
  drop_in_paths?: string[];
  user?: string | null;
  group?: string | null;
  working_directory?: string | null;
  binary_path?: string | null;
  config_path?: string | null;
  config_root?: string | null;
  control_group?: string | null;
  hardening?: {
    available: boolean;
    checks: Record<string, boolean | null>;
    checked_count: number;
    enabled_count: number;
    disabled_count: number;
    protect_system: string | null;
    protect_home: string | null;
    restrict_address_families: string[] | null;
  };
  dependencies?: {
    requires: string[] | null;
    wants: string[] | null;
    after: string[] | null;
    before: string[] | null;
    part_of: string[] | null;
    complete: boolean;
  };
  restart_policy?: { mode: string | null; delay: string | null };
  last_exit?: { result: string | null; status: number | null };
  restart_count?: number | null;
  inspection_status: string;
  match_reason?: string;
};

type RuntimeConfigNode = {
  index: number;
  type: string;
  kind: string;
  role: string;
  settings: {
    addresses?: Array<{ field: string; host: string }>;
    ports?: Array<{
      field: string;
      port?: number;
      ports?: number[];
      range?: [number, number];
    }>;
    protocols?: Record<string, string>;
    flags?: Record<string, boolean>;
    numeric?: Record<string, number>;
  };
};

type RuntimeConfigFile = {
  index: number;
  status: string;
  node_count: number;
  edge_count: number;
  node_types: Array<{ type: string; count: number }>;
  nodes: RuntimeConfigNode[];
  truncated: boolean;
  graph_validation: {
    checked: boolean;
    complete: boolean;
    valid: boolean | null;
    errors: number;
    warnings: number;
    schema_nodes_checked: number;
  };
};

type RuntimeConfigInspection = {
  unit: string | null;
  status: string;
  available: boolean;
  read_only: boolean;
  secrets_redacted: boolean;
  core_config: string | null;
  files: RuntimeConfigFile[];
  summary: {
    files_referenced: number;
    files_read: number;
    nodes: number;
    edge_count: number;
    node_types: Array<{ type: string; count: number }>;
    listeners: number;
    connectors: number;
    graphs_checked: number;
    graphs_valid: number;
    graphs_invalid: number;
    graphs_unavailable: number;
    graph_errors: number;
    graph_warnings: number;
  };
  complete?: boolean;
  warnings: string[];
};

type RuntimeServiceDiscovery = {
  status: string;
  available: boolean;
  services: RuntimeServiceSummary[];
  message?: string;
  reason?: string;
  read_only?: boolean;
  scan?: {
    candidate_units: number;
    direct_units_available: number;
    direct_units_scanned: number;
    direct_units_truncated: boolean;
    custom_units_available: number;
    custom_units_offset: number;
    custom_units_scanned: number;
    custom_units_scanned_total: number;
    custom_units_next_offset: number | null;
    custom_units_has_more: boolean;
    custom_units_retry_required: boolean;
    failed_units: number;
    max_custom_units: number;
    complete: boolean;
  };
  limitations?: string[];
};

type ServiceCgroupMetrics = {
  status: string;
  available: boolean;
  read_only: boolean;
  reason?: string;
  cgroup_version: string | null;
  cpu: {
    available: boolean;
    quota_available: boolean;
    quota_cores: number | null;
    period_us: number | null;
    usage_usec: number | null;
    user_usec: number | null;
    system_usec: number | null;
    nr_periods: number | null;
    nr_throttled: number | null;
    throttled_usec: number | null;
  };
  memory: {
    available: boolean;
    limit_available: boolean;
    limit_bytes: number | null;
    current_bytes: number | null;
    peak_bytes: number | null;
    usage_percent: number | null;
    events: Record<string, number>;
  };
  processes: {
    available: boolean;
    limit_available: boolean;
    current: number | null;
    limit: number | null;
    limit_unlimited: boolean | null;
  };
  limitations: string[];
};

function formatDurationUsec(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value) || value < 0) return "—";
  const seconds = value / 1_000_000;
  if (seconds < 60) return `${seconds.toFixed(2)} s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${(seconds % 60).toFixed(0)}s`;
}



type ServiceProcessMetrics = {
  status: string;
  available: boolean;
  read_only: boolean;
  reason?: string;
  scope: string;
  cpu: {
    available: boolean;
    user_seconds: number | null;
    system_seconds: number | null;
    total_seconds: number | null;
  };
  memory: {
    available: boolean;
    rss_bytes: number | null;
    peak_rss_bytes: number | null;
    virtual_bytes: number | null;
  };
  threads: { available: boolean; current: number | null };
  io: {
    available: boolean;
    read_bytes: number | null;
    write_bytes: number | null;
    read_chars: number | null;
    write_chars: number | null;
    read_calls: number | null;
    write_calls: number | null;
  };
  limitations: string[];
};

type RuntimePortObservation = {
  unit: string | null;
  status: string;
  available: boolean;
  read_only: boolean;
  owner_attribution: string;
  listeners: Array<{
    node_index: number | null;
    node_type: string;
    protocol: string;
    bind_addresses: string[];
    port_field: string;
    port_kind: string;
    configured_port: number | null;
    configured_ports: number[] | null;
    configured_range: [number, number] | null;
    configured_port_count: number;
    presence: string;
    observed_port_count: number;
    observed_ports: number[];
    socket_table_status: string;
    socket_table_families: Record<string, boolean>;
    established_connections?: {
      status: string;
      observed_count: number | null;
      complete: boolean;
      scope: string;
      owner_attribution: string;
    };
  }>;
  summary: {
    listeners_checked: number;
    listeners_with_observed_ports: number;
    listeners_without_observed_ports: number;
    listeners_partial: number;
    listeners_unavailable: number;
  };
  socket_tables?: Record<string, { status: string; families: Record<string, boolean> }>;
  config_complete?: boolean;
  truncated?: boolean;
  warnings: string[];
};

type HostMetrics = {
  status: string;
  available: boolean;
  read_only: boolean;
  reason?: string;
  host?: {
    cpu_logical_count: number;
    load_average_1m_5m_15m: number[] | null;
    uptime_seconds: number | null;
    memory_total_bytes: number | null;
    memory_available_bytes: number | null;
    memory_used_bytes: number | null;
    memory_used_percent: number | null;
  };
  cgroup?: {
    available: boolean;
    version: string | null;
    cpu_quota_available: boolean;
    cpu_quota_cores: number | null;
    effective_cpu_cores: number | null;
    cpu_period_us: number | null;
    memory_metrics_available: boolean;
    memory_limit_bytes: number | null;
    memory_current_bytes: number | null;
    memory_usage_percent: number | null;
  };
  manager_process?: {
    available?: boolean;
    vmrss_bytes?: number | null;
    vmsize_bytes?: number | null;
    threads?: number | null;
    open_file_descriptors?: number | null;
    open_file_limit?: number | null;
    open_file_limit_unlimited?: boolean | null;
  };
  limitations?: string[];
};

type NetworkMetricsInterface = {
  name: string;
  rx_bytes: number;
  tx_bytes: number;
  rx_bytes_per_second: number | null;
  tx_bytes_per_second: number | null;
  rate_status: string;
};

type NetworkMetrics = {
  status: string;
  available: boolean;
  history_persisted: boolean;
  sampled_at: number;
  sample_interval_seconds: number | null;
  interfaces: NetworkMetricsInterface[];
  history: Array<{
    sampled_at: number;
    interfaces: Array<{ name: string; rx_bytes: number; tx_bytes: number }>;
  }>;
  history_count: number;
  history_limit: number;
  history_max_samples: number;
  retention_seconds: number;
  truncated?: boolean;
  warnings: string[];
};

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unitIndex = -1;
  do {
    value /= 1024;
    unitIndex += 1;
  } while (value >= 1024 && unitIndex < units.length - 1);
  return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[unitIndex]}`;
}

function formatBytesPerSecond(bytesPerSecond: number | null | undefined): string {
  return bytesPerSecond == null ? "—" : `${formatBytes(bytesPerSecond)}/s`;
}

function getRecentNetworkRates(history: NetworkMetrics["history"], interfaceName: string) {
  const rates: Array<{
    sampled_at: number;
    rx_bytes_per_second: number;
    tx_bytes_per_second: number;
  }> = [];
  for (let index = 1; index < history.length; index += 1) {
    const previousSample = history[index - 1];
    const currentSample = history[index];
    const interval = currentSample.sampled_at - previousSample.sampled_at;
    if (interval <= 0 || interval > 300) continue;
    const previous = previousSample.interfaces.find((item) => item.name === interfaceName);
    const current = currentSample.interfaces.find((item) => item.name === interfaceName);
    if (!previous || !current) continue;
    if (current.rx_bytes < previous.rx_bytes || current.tx_bytes < previous.tx_bytes) continue;
    rates.push({
      sampled_at: currentSample.sampled_at,
      rx_bytes_per_second: (current.rx_bytes - previous.rx_bytes) / interval,
      tx_bytes_per_second: (current.tx_bytes - previous.tx_bytes) / interval,
    });
  }
  return rates.slice(-5).reverse();
}

function formatUptime(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  return days > 0 ? `${days}d ${hours}h ${minutes}m` : `${hours}h ${minutes}m`;
}

function randomBase64Url(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  window.crypto.getRandomValues(bytes);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return window.btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

type CatalogNode = {
  type: string;
  family: string;
  paired_node: string | null;
  description: string;
  common_placement: string;
  documentation_url: string;
  schema_status: string;
  runtime_support: string;
};

type CatalogResponse = {
  items: CatalogNode[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
};

type ValidationIssue = {
  path: string;
  message: string;
};

type CoreValidation = {
  valid: boolean;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  runtime_validation_required: boolean;
  message: string;
};

type SchemaField = {
  type?: string | string[];
  const?: unknown;
  enum?: unknown[];
  default?: unknown;
  description?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  oneOf?: SchemaField[];
  properties?: Record<string, SchemaField>;
  required?: string[];
  items?: { properties?: Record<string, SchemaField>; type?: string; items?: SchemaField };
  "x-waterwall-defaults"?: Record<string, unknown>;
  "x-waterwall-validation"?: string[];
};

type NodeSchema = {
  properties: Record<string, SchemaField>;
  required?: string[];
  "x-waterwall": {
    node_type: string;
    documentation_version: number;
    schema_status: string;
    runtime_support: string;
    paired_node?: string;
    notes?: string[];
  };
};

type NodeValidation = {
  valid: boolean;
  node_type: string;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  documentation_version: number;
  schema_status: string;
  runtime_validation_required: boolean;
  message: string;
};

type GraphConnectionCheck = {
  status: "compatible" | "incompatible" | "unknown" | "ambiguous";
  kind?: string;
  from_node: string;
  to_node: string;
  from_type: string;
  to_type: string;
  through_node?: string;
  through_type?: string;
  left_side?: "prev" | "next";
  right_side?: "prev" | "next";
  relation?: "same" | "opposite";
  reason?: string;
  from_output?: string;
  to_input?: string;
  recommended_bridges: string[];
  paths?: string[];
  message: string;
};

type GraphValidation = {
  valid: boolean;
  config_name: string | null;
  node_count: number;
  chain_heads: string[];
  schema_nodes_checked: number;
  connections_checked: number;
  connection_checks: GraphConnectionCheck[];
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  runtime_validation_required: boolean;
  message: string;
};

type PairValidation = {
  valid: boolean;
  pair_count: number;
  pair_checks: Array<{
    client_node: string;
    server_node: string;
    client_type: string;
    server_type: string;
    checks: string[];
  }>;
  client_graph: GraphValidation | null;
  server_graph: GraphValidation | null;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  runtime_validation_required: boolean;
  message: string;
};

type ConfigArtifact = {
  endpoint_id: string;
  endpoint_label: string;
  file_name: string;
  sha256: string;
  config: Record<string, unknown>;
};

type PairCompileResult = {
  compiled: boolean;
  compiler_version: string;
  endpoints: {
    client: { id: string; label: string } | null;
    server: { id: string; label: string } | null;
  };
  artifacts: { client: ConfigArtifact; server: ConfigArtifact } | null;
  pair_manifest: Array<{
    client_node: string;
    server_node: string;
    client_type: string;
    server_type: string;
  }>;
  normalizations: Array<{ path: string; change: string }>;
  validation: PairValidation;
  errors: ValidationIssue[];
  warnings: ValidationIssue[];
  runtime_validation_required: boolean;
  message: string;
};

type TopologyDraft = {
  template: "tcp-forward" | "tcp-encrypted";
  clientEndpointId: string;
  clientEndpointLabel: string;
  serverEndpointId: string;
  serverEndpointLabel: string;
  clientListenAddress: string;
  clientListenPort: number;
  remoteAddress: string;
  remotePort: number;
  serverListenAddress: string;
  serverListenPort: number;
  destinationAddress: string;
  destinationPort: number;
  password: string;
  salt: string;
  kdfIterations: number;
};

type TopologyBuildResult = PairCompileResult & {
  built: boolean;
  template: string;
  topology: {
    client_flow: string[];
    server_flow: string[];
  } | null;
};

type RuntimeEndpointResult = {
  status: string;
  exit_code: number | null;
  startup_marker_seen: boolean;
  startup_stage?: string;
  diagnostic_code?: string;
  diagnostic_message?: string;
  duration_ms: number;
  output_truncated: boolean;
  message: string;
};

type RuntimeCapabilityEndpoint = {
  startup_status: string;
  graph_startup_observed: boolean;
  node_types_in_graph: string[];
  node_types_truncated: boolean;
};

type RuntimeCapabilityProbe = {
  status: string;
  method: string;
  waterwall_version: string;
  endpoints: {
    client: RuntimeCapabilityEndpoint;
    server: RuntimeCapabilityEndpoint;
  };
  scope: string;
};

type RuntimePairValidation = {
  status: string;
  available: boolean;
  reason?: string;
  waterwall_version?: string;
  capability_probe?: RuntimeCapabilityProbe;
  sandbox_runtime_probe?: RuntimeEndpointResult | null;
  isolation?: {
    backend: string;
    namespaces: string[];
    network: string;
    filesystem: string;
    capabilities: string;
    host_sysctls: string;
  };
  client: RuntimeEndpointResult | null;
  server: RuntimeEndpointResult | null;
  message?: string;
  errors?: ValidationIssue[];
  limitations?: string[];
};


type DeploymentPeerProfile = {
  profile_id: string;
  remote_manager_id: string;
  remote_agent_id: string;
  remote_role: "client" | "server";
  host: string;
  port: number;
  server_hostname: string;
  trust_mode: string;
};

type DeploymentPeerStatus = {
  peer_type: "local" | "remote";
  manager_id: string;
  local_role: "client" | "server";
  state: string;
  error_code?: string | null;
  health?: {
    manager_core_service?: string;
    manager_owned_listener?: { status?: string; address?: string; port?: number };
    tcp_target?: { status?: string; address?: string; port?: number };
  } | null;
  rollback_result?: {
    rolled_back?: boolean;
    already_rolled_back?: boolean;
    previous_config_restored?: boolean;
    service_active?: boolean;
  } | null;
};

type TwoHostDeploymentResult = {
  deployment_id: string;
  state: string;
  runtime_validation_skipped?: boolean;
  commit_performed?: boolean;
  failure_phase?: string | null;
  failure_code?: string | null;
  rollback_complete?: boolean | null;
  health_checks?: Array<{
    peer_type: string;
    manager_id: string;
    local_role: string;
    state: string;
    health: DeploymentPeerStatus["health"];
  }>;
  peers: DeploymentPeerStatus[];
};

const topologyInitial: TopologyDraft = {
  template: "tcp-encrypted",
  clientEndpointId: "endpoint-a",
  clientEndpointLabel: "Endpoint A",
  serverEndpointId: "endpoint-b",
  serverEndpointLabel: "Endpoint B",
  clientListenAddress: "127.0.0.1",
  clientListenPort: 1080,
  remoteAddress: "203.0.113.10",
  remotePort: 9443,
  serverListenAddress: "0.0.0.0",
  serverListenPort: 9443,
  destinationAddress: "127.0.0.1",
  destinationPort: 443,
  password: "",
  salt: "tunnel-alpha",
  kdfIterations: 12000,
};

const configSample = JSON.stringify({
  name: "simple-tcp-forward",
  author: "waterwall-user",
  "config-version": 1,
  "core-minimum-version": 0,
  nodes: [
    {
      name: "listen-local",
      type: "TcpListener",
      settings: { address: "127.0.0.1", port: 8080, nodelay: true },
      next: "connect-example",
    },
    {
      name: "connect-example",
      type: "TcpConnector",
      settings: { address: "example.com", port: 80 },
    },
  ],
}, null, 2);

const pairSample = JSON.stringify({
  client_endpoint: { id: "endpoint-a", label: "Endpoint A" },
  server_endpoint: { id: "endpoint-b", label: "Endpoint B" },
  client_config: {
    name: "endpoint-a-client",
    author: "waterwall-manager",
    "config-version": 1,
    nodes: [
      {
        name: "entry",
        type: "TcpListener",
        settings: { address: "0.0.0.0", port: 7589 },
        next: "header-out",
      },
      {
        name: "header-out",
        type: "HeaderClient",
        settings: { data: "src_context->port" },
        next: "mux-out",
      },
      {
        name: "mux-out",
        type: "MuxClient",
        settings: { mode: "counter", "connection-capacity": 128 },
        next: "encrypt-out",
      },
      {
        name: "encrypt-out",
        type: "EncryptionClient",
        settings: {
          algorithm: "chacha20-poly1305",
          password: "REPLACE_WITH_32_BYTE_KEY",
          salt: "tunnel-a",
          "kdf-iterations": 12000,
          "max-frame-size": 16356,
        },
        next: "relay",
      },
      {
        name: "relay",
        type: "TcpConnector",
        settings: { address: "198.51.100.20", port: 7591 },
      },
    ],
  },
  server_config: {
    name: "endpoint-b-server",
    author: "waterwall-manager",
    "config-version": 1,
    nodes: [
      {
        name: "entry",
        type: "TcpListener",
        settings: { address: "0.0.0.0", port: 7591 },
        next: "encrypt-in",
      },
      {
        name: "encrypt-in",
        type: "EncryptionServer",
        settings: {
          algorithm: "chacha20-poly1305",
          password: "REPLACE_WITH_32_BYTE_KEY",
          salt: "tunnel-a",
          "kdf-iterations": 12000,
          "max-frame-size": 16356,
        },
        next: "mux-in",
      },
      {
        name: "mux-in",
        type: "MuxServer",
        settings: { keepalive: true, "max-children": 10000 },
        next: "header-in",
      },
      {
        name: "header-in",
        type: "HeaderServer",
        settings: { override: "dest_context->port" },
        next: "service",
      },
      {
        name: "service",
        type: "TcpConnector",
        settings: { address: "127.0.0.1", port: 443 },
      },
    ],
  },
  pairs: [
    { client_node: "encrypt-out", server_node: "encrypt-in" },
    { client_node: "mux-out", server_node: "mux-in" },
    { client_node: "header-out", server_node: "header-in" },
  ],
}, null, 2);

const coreSample = JSON.stringify({
  configs: ["configs/server.json"],
  log: {
    path: "log/",
    internal: { loglevel: "INFO", file: "internal.log", console: true },
    core: { loglevel: "INFO", file: "core.log", console: true },
    network: { loglevel: "INFO", file: "network.log", console: true },
    dns: { loglevel: "INFO", file: "dns.log", console: true },
  },
  misc: {
    workers: 4,
    "ram-profile": "server",
    mtu: 1500,
    splice: true,
    "tcp-tune": true,
    "try-enabling-bbr": true,
    "libs-path": "libs/",
  },
  dns: {
    "domain-strategy": "prefer-ipv4",
    flags: ["edns", "stayopen"],
  },
}, null, 2);

function createNodeExample(nodeType: string): string {
  const examples: Record<string, unknown> = {
    TcpListener: {
      name: "tcp-entry",
      type: "TcpListener",
      settings: { address: "0.0.0.0", port: 7589 },
      next: "outbound",
    },
    UdpListener: {
      name: "udp-entry",
      type: "UdpListener",
      settings: { address: "0.0.0.0", port: 7589 },
      next: "outbound",
    },
    TcpConnector: {
      name: "tcp-outbound",
      type: "TcpConnector",
      settings: { address: "192.0.2.10", port: 7591 },
    },
    UdpConnector: {
      name: "udp-outbound",
      type: "UdpConnector",
      settings: { address: "192.0.2.10", port: 7591 },
    },
    EncryptionClient: {
      name: "encryption-client",
      type: "EncryptionClient",
      settings: { algorithm: "chacha20-poly1305", password: "CHANGE_ME_32_BYTES_MAX" },
      next: "transport",
    },
    EncryptionServer: {
      name: "encryption-server",
      type: "EncryptionServer",
      settings: { algorithm: "chacha20-poly1305", password: "CHANGE_ME_32_BYTES_MAX" },
      next: "service",
    },
    MuxClient: {
      name: "mux-client",
      type: "MuxClient",
      settings: { mode: "counter", "connection-capacity": 128 },
      next: "transport",
    },
    MuxServer: {
      name: "mux-server",
      type: "MuxServer",
      settings: {},
      next: "service",
    },
    HeaderClient: {
      name: "header-client",
      type: "HeaderClient",
      settings: { data: "src_context->port" },
      next: "transport",
    },
    HeaderServer: {
      name: "header-server",
      type: "HeaderServer",
      settings: { override: "dest_context->port" },
      next: "service",
    },
    Socks5Client: {
      name: "socks-client",
      type: "Socks5Client",
      settings: {
        address: "dest_context->address",
        port: "dest_context->port",
        user: "CHANGE_ME_USER",
        pass: "CHANGE_ME_PASSWORD",
        protocol: "tcp",
      },
      next: "carrier",
    },
    Socks5Server: {
      name: "socks-server",
      type: "Socks5Server",
      settings: { "auth-client-node-name": "auth-service", connect: true, udp: false },
      next: "outbound",
    },
    VlessClient: {
      name: "vless-client",
      type: "VlessClient",
      settings: {
        uuid: "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
        address: "dest_context->address",
        port: "dest_context->port",
        protocol: "tcp",
      },
      next: "carrier",
    },
    VlessServer: {
      name: "vless-server",
      type: "VlessServer",
      settings: {
        uuids: ["8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3"],
        connect: true,
        udp: true,
      },
      next: "outbound",
    },
    TrojanClient: {
      name: "trojan-client",
      type: "TrojanClient",
      settings: {
        password: "CHANGE_ME_TROJAN_PASSWORD",
        "target-address": "dest_context->address",
        port: "dest_context->port",
        protocol: "tcp",
      },
      next: "tls",
    },
    TrojanServer: {
      name: "trojan-server",
      type: "TrojanServer",
      settings: { password: "CHANGE_ME_TROJAN_PASSWORD", connect: true, udp: true },
      next: "outbound",
    },
    HttpClient: {
      name: "http-client",
      type: "HttpClient",
      settings: { host: "example.com", path: "/tunnel", "http-version": 1, method: "POST" },
      next: "tls-client",
    },
    HttpServer: {
      name: "http-server",
      type: "HttpServer",
      settings: { "http-version": 1, host: "example.com", path: "/tunnel", method: "POST", status: 200 },
      next: "service",
    },
    TlsClient: {
      name: "tls-client",
      type: "TlsClient",
      settings: { sni: "example.com", alpns: ["http/1.1"], verify: true },
      next: "tcp-out",
    },
    TlsServer: {
      name: "tls-server",
      type: "TlsServer",
      settings: {
        "cert-file": "/etc/waterwall/certs/server.crt",
        "key-file": "/etc/waterwall/certs/server.key",
        "select-alpns": ["http/1.1"],
      },
      next: "http-server",
    },
  };
  return JSON.stringify(examples[nodeType] ?? { name: "new-node", type: nodeType, settings: {} }, null, 2);
}

function schemaFieldType(field: SchemaField): string {
  if (Array.isArray(field.type)) return field.type.join(" | ");
  if (field.type) return field.type;
  if (field.oneOf) {
    const types = [...new Set(field.oneOf.map((item) => schemaFieldType(item)))];
    return types.join(" | ");
  }
  return field.properties || field.items?.properties ? "object" : "value";
}

function schemaNestedFieldNames(field: SchemaField): string[] {
  const names = new Set<string>();
  Object.keys(field.properties ?? {}).forEach((name) => names.add(name));
  Object.keys(field.items?.properties ?? {}).forEach((name) => names.add(name));
  field.oneOf?.forEach((item) => {
    Object.keys(item.properties ?? {}).forEach((name) => names.add(name));
    Object.keys(item.items?.properties ?? {}).forEach((name) => names.add(name));
  });
  return [...names];
}

function schemaFieldSummary(field: SchemaField): string[] {
  const details: string[] = [];
  if (field.enum) details.push(`Allowed: ${field.enum.map(String).join(", ")}`);
  if (field.minimum !== undefined || field.maximum !== undefined) {
    details.push(`Range: ${field.minimum ?? "−∞"} to ${field.maximum ?? "+∞"}`);
  }
  if (field.minLength !== undefined || field.maxLength !== undefined) {
    details.push(`Length: ${field.minLength ?? 0} to ${field.maxLength ?? "unbounded"}`);
  }
  if (field.minItems !== undefined || field.maxItems !== undefined) {
    details.push(`Items: ${field.minItems ?? 0} to ${field.maxItems ?? "unbounded"}`);
  }
  if (field.default !== undefined) details.push(`Default: ${JSON.stringify(field.default)}`);
  const nested = schemaNestedFieldNames(field);
  if (nested.length > 0) details.push(`Nested fields: ${nested.join(", ")}`);
  if (field["x-waterwall-defaults"]) {
    details.push(`Defaults by mode: ${JSON.stringify(field["x-waterwall-defaults"])}`);
  }
  return details;
}

type AuditEvent = {
  event_id: number;
  occurred_at: number;
  event_type: string;
  outcome: string;
  actor: string | null;
  client_ref: string;
};

type AuditLogReport = {
  items: AuditEvent[];
  total: number;
  retention_days: number;
};

type OperationsHistoryItem = {
  sampled_at: number;
  host_uptime_seconds: number | null;
  host_memory_used_percent: number | null;
  core_active_state: string | null;
  core_restart_count: number | null;
  core_cpu_cores_used: number | null;
  core_cpu_quota_percent: number | null;
  core_memory_usage_percent: number | null;
  core_memory_current_bytes: number | null;
};

type OperationsHistoryEvent = {
  event_id: number;
  occurred_at: number;
  code: string;
  severity: string;
  message: string;
  numeric_value: number | null;
};

type OperationsAlert = {
  code: string;
  severity: string;
  message: string;
  first_seen: number;
  last_seen: number;
  active: boolean;
  numeric_value: number | null;
};

type OperationsHistoryReport = {
  status: string;
  sample_count: number;
  sample_limit: number;
  retention_days: number;
  items: OperationsHistoryItem[];
  events: OperationsHistoryEvent[];
  alerts: OperationsAlert[];
  latest_sample_at: number | null;
  previous_sample_at: number | null;
  cpu_metric_note: string;
  sampling_note: string;
};

type CoreTunnelHistoryGeneration = {
  generation_id: string | null;
  mode: "single" | "multi" | "empty";
  created_at: number | null;
  current: boolean;
  tunnels: Array<{
    tunnel_id: string;
    name: string;
    role: "client" | "server";
    node_count: number;
  }>;
  diff_from_previous: {
    added_tunnel_ids: string[];
    removed_tunnel_ids: string[];
    changed_tunnel_ids: string[];
    added_count: number;
    removed_count: number;
    changed_count: number;
  } | null;
  tunnel_count: number;
  node_count: number;
};

type CoreTunnelListReport = {
  mode: "empty" | "single" | "multi";
  generation_id?: string | null;
  items: Array<{
    tunnel_id: string;
    name: string;
    role: "client" | "server";
    node_count: number;
    status: string;
  }>;
  total: number;
  history?: CoreTunnelHistoryGeneration[];
};

type ManagerBackup = {
  id: string;
  status: "created" | "not_verified" | "unsafe" | "verified";
  size_bytes: number;
  modified_at?: string;
  created_at?: string;
  archive_sha256?: string;
  entry_count?: number;
};

type ManagerBackupList = {
  items: ManagerBackup[];
  total: number;
  max_backups: number;
};

const sections = [
  { icon: Activity, title: "Dashboard", detail: "Host health and tunnel overview" },
  { icon: Server, title: "Servers", detail: "Local host and paired agents" },
  { icon: Network, title: "WaterWall Core", detail: "Install and manage the Manager-owned Core" },
  { icon: GitBranch, title: "Tunnel Builder", detail: "Visual chains and expert JSON" },
  { icon: Blocks, title: "Node Catalog", detail: "Documented WaterWall nodes" },
  { icon: SlidersHorizontal, title: "Core Settings", detail: "Workers, memory, DNS and logs" },
  { icon: Network, title: "Monitoring & Logs", detail: "Host/Core resources and audit history" },
  { icon: Database, title: "Backups", detail: "Snapshots, diffs and rollback" },
];


type AgentPeer = {
  agent_id: string;
  manager_id: string;
  fingerprint: string;
  display_name: string;
  status: "pending_approval" | "approved" | "revoked";
  created_at: number;
  approved_at: number | null;
  revoked_at: number | null;
};

type AgentDeploymentPermission = {
  client_role_authorized: boolean;
  server_role_authorized: boolean;
};

function AgentManagement() {
  const [agents, setAgents] = useState<AgentPeer[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | AgentPeer["status"]>("all");
  const [ttlSeconds, setTtlSeconds] = useState(600);
  const [inviting, setInviting] = useState(false);
  const [invitationBundle, setInvitationBundle] = useState("");
  const [requestBundleText, setRequestBundleText] = useState("");
  const [requestResult, setRequestResult] = useState("");
  const [acceptBundleText, setAcceptBundleText] = useState("");
  const [responseImportText, setResponseImportText] = useState("");
  const [connectionBundles, setConnectionBundles] = useState<Record<string, string>>({});
  const [pairingBusy, setPairingBusy] = useState("");
  const [pairingFeedback, setPairingFeedback] = useState("");
  const [copyFeedback, setCopyFeedback] = useState("");
  const [displayName, setDisplayName] = useState("this-server");
  const [invitationBundleInput, setInvitationBundleInput] = useState("");
  const [listenHost, setListenHost] = useState("0.0.0.0");
  const [advertisedHost, setAdvertisedHost] = useState(() => {
    const hostname = window.location.hostname;
    return hostname && hostname !== "localhost" ? hostname : "";
  });
  const [listenPort, setListenPort] = useState("24786");
  const [endpointRole, setEndpointRole] = useState<"server" | "client">("server");
  const [actingAgentId, setActingAgentId] = useState<string | null>(null);
  const [deploymentPermissions, setDeploymentPermissions] = useState<Record<string, AgentDeploymentPermission>>({});
  const [deploymentPermissionError, setDeploymentPermissionError] = useState("");
  const [permissionChangingAgent, setPermissionChangingAgent] = useState<string | null>(null);
  const [quickConnectionCode, setQuickConnectionCode] = useState("");
  const [quickConnectionCodeInput, setQuickConnectionCodeInput] = useState("");
  const [quickConnectionName, setQuickConnectionName] = useState("this-server");
  const [quickConnectionBusy, setQuickConnectionBusy] = useState("");

  async function refreshAgents() {
    setRefreshing(true);
    setError("");
    try {
      const response = await panelFetch("/api/agents");
      const payload = (await response.json().catch(() => null)) as
        | { agents?: AgentPeer[]; detail?: string }
        | null;
      if (!response.ok) throw new Error(payload?.detail ?? "Agent registry could not be loaded.");
      const loadedAgents = Array.isArray(payload?.agents) ? payload.agents : [];
      setAgents(loadedAgents);
      setDeploymentPermissionError("");
      const permissionResults = await Promise.all(
        loadedAgents.filter((agent) => agent.status === "approved").map(async (agent) => {
          try {
            const permissionResponse = await panelFetch(
              "/api/agents/" + encodeURIComponent(agent.agent_id) + "/deployment-permission"
            );
            const permissionPayload = await permissionResponse.json().catch(() => null) as
              | (AgentDeploymentPermission & { detail?: string }) | null;
            if (!permissionResponse.ok || !permissionPayload) throw new Error("Permission unavailable");
            return [agent.agent_id, {
              client_role_authorized: permissionPayload.client_role_authorized === true,
              server_role_authorized: permissionPayload.server_role_authorized === true,
            }] as const;
          } catch {
            return [agent.agent_id, null] as const;
          }
        })
      );
      const nextPermissions: Record<string, AgentDeploymentPermission> = {};
      let failures = 0;
      for (const [agentId, permission] of permissionResults) {
        if (permission) nextPermissions[agentId] = permission;
        else failures += 1;
      }
      setDeploymentPermissions(nextPermissions);
      if (failures > 0) setDeploymentPermissionError("Could not read deployment-role grants for " + failures + " approved Agent(s).");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Agent registry unavailable.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => { void refreshAgents(); }, []);

  const counts = useMemo(() => ({
    all: agents.length,
    pending_approval: agents.filter((agent) => agent.status === "pending_approval").length,
    approved: agents.filter((agent) => agent.status === "approved").length,
    revoked: agents.filter((agent) => agent.status === "revoked").length,
  }), [agents]);

  const visibleAgents = statusFilter === "all" ? agents : agents.filter((agent) => agent.status === statusFilter);

  async function copyBundle(value: string, label: string) {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopyFeedback(label + " copied. Paste it into the other Manager panel.");
    } catch {
      setCopyFeedback("Clipboard access is unavailable here. Select the text in the box and copy it manually.");
    }
  }

  async function createQuickConnectionCode() {
    setQuickConnectionBusy("create");
    setActionError("");
    setPairingFeedback("");
    setQuickConnectionCode("");
    try {
      const response = await panelFetch("/api/agents/pairing-invitations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ttl_seconds: 300,
          listener: {
            listen_host: listenHost.trim(),
            listen_port: Number(listenPort),
            advertised_host: advertisedHost.trim(),
            endpoint_role: endpointRole,
          },
        }),
      });
      const payload = await response.json().catch(() => null) as
        | { code?: string; detail?: string } | null;
      if (!response.ok || !payload?.code) {
        throw new Error(payload?.detail ?? "Could not create a one-time connection code.");
      }
      setQuickConnectionCode(payload.code);
      setPairingFeedback("Connection code created. It expires in five minutes; share it privately.");
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Connection code creation failed.");
    } finally {
      setQuickConnectionBusy("");
    }
  }

  async function connectWithQuickCode() {
    setQuickConnectionBusy("connect");
    setActionError("");
    setPairingFeedback("");
    try {
      const response = await panelFetch("/api/agents/pairing/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: quickConnectionCodeInput.trim(),
          display_name: quickConnectionName.trim(),
        }),
      });
      const payload = await response.json().catch(() => null) as
        | { status?: string; endpoint_role?: string; detail?: string } | null;
      if (!response.ok || payload?.status !== "connected") {
        throw new Error(payload?.detail ?? "The secure Manager connection could not be completed.");
      }
      setQuickConnectionCodeInput("");
      setPairingFeedback(
        "Secure connection established. The other Manager's " +
        (payload.endpoint_role === "server" ? "Server" : "Client") +
        " role was detected automatically. No Core configuration was deployed."
      );
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Manager connection failed.");
    } finally {
      setQuickConnectionBusy("");
    }
  }

  async function createInvitation() {
    setInviting(true);
    setActionError("");
    setPairingFeedback("");
    setCopyFeedback("");
    setInvitationBundle("");
    try {
      const response = await panelFetch("/api/agents/pairing-invitations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ttl_seconds: ttlSeconds,
          listener: {
            listen_host: listenHost.trim(),
            listen_port: Number(listenPort),
            advertised_host: advertisedHost.trim(),
            endpoint_role: endpointRole,
          },
        }),
      });
      const payload = await response.json().catch(() => null) as
        | { bundle?: object; detail?: string } | null;
      if (!response.ok || !payload?.bundle) throw new Error(payload?.detail ?? "Could not prepare the receiving Manager.");
      setInvitationBundle(JSON.stringify(payload.bundle, null, 2));
      setPairingFeedback("Listener prepared and started. The one-time invitation is ready to copy.");
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Invitation creation failed.");
    } finally {
      setInviting(false);
    }
  }

  async function preparePairingRequest() {
    setPairingBusy("prepare");
    setActionError("");
    setRequestResult("");
    setCopyFeedback("");
    try {
      const response = await panelFetch("/api/agents/pairing/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ invitation_bundle: invitationBundleInput, display_name: displayName }),
      });
      const payload = await response.json().catch(() => null) as
        | { bundle?: object; detail?: string } | null;
      if (!response.ok || !payload?.bundle) throw new Error(payload?.detail ?? "Could not prepare the pairing request.");
      setRequestBundleText(JSON.stringify(payload.bundle, null, 2));
      setRequestResult("Signed request created. Your private key remains on this server.");
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Pairing request failed.");
    } finally {
      setPairingBusy("");
    }
  }

  async function acceptPairingRequest() {
    setPairingBusy("accept");
    setActionError("");
    setPairingFeedback("");
    try {
      const response = await panelFetch("/api/agents/pairing/accept", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ request_bundle: acceptBundleText }),
      });
      const payload = await response.json().catch(() => null) as
        | { agent?: { display_name?: string; agent_id?: string }; detail?: string } | null;
      if (!response.ok || !payload?.agent?.agent_id) throw new Error(payload?.detail ?? "Pairing request was rejected.");
      setAcceptBundleText("");
      setPairingFeedback("Agent " + (payload.agent.display_name ?? "") + " registered and waiting for approval.");
      await refreshAgents();
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Could not accept the pairing request.");
    } finally {
      setPairingBusy("");
    }
  }

  async function issueConnectionBundle(agent: AgentPeer) {
    setPairingBusy("issue:" + agent.agent_id);
    setActionError("");
    try {
      const response = await panelFetch("/api/agents/" + encodeURIComponent(agent.agent_id) + "/connection-bundle", {
        method: "POST",
      });
      const payload = await response.json().catch(() => null) as
        | ({ format?: string } & Record<string, unknown> & { detail?: string }) | null;
      if (!response.ok || payload?.format !== "waterwall-manager-pairing-response") {
        throw new Error(payload?.detail ?? "Could not create the connection response.");
      }
      setConnectionBundles((current) => ({ ...current, [agent.agent_id]: JSON.stringify(payload, null, 2) }));
      setPairingFeedback("Response package created for " + agent.display_name + ".");
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Certificate package creation failed.");
    } finally {
      setPairingBusy("");
    }
  }

  async function importConnectionBundle() {
    setPairingBusy("import");
    setActionError("");
    setPairingFeedback("");
    try {
      const response = await panelFetch("/api/agents/outbound-peers/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ response_bundle: responseImportText }),
      });
      const payload = await response.json().catch(() => null) as
        | { status?: string; endpoint?: { host?: string; port?: number }; detail?: string } | null;
      if (!response.ok || payload?.status !== "connected") throw new Error(payload?.detail ?? "Could not import the connection response.");
      setResponseImportText("");
      setPairingFeedback("Secure peer profile saved for " + (payload.endpoint?.host ?? "remote Manager") + ":" + (payload.endpoint?.port ?? "") + ". Ready for Tunnel Builder.");
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Connection response import failed.");
    } finally {
      setPairingBusy("");
    }
  }

  async function updateAgent(agent: AgentPeer, action: "approve" | "revoke") {
    const verb = action === "approve" ? "approve" : "revoke access to";
    if (!window.confirm("Are you sure you want to " + verb + " Agent “" + agent.display_name + "”?")) return;
    setActingAgentId(agent.agent_id);
    setActionError("");
    try {
      const response = await panelFetch("/api/agents/" + encodeURIComponent(agent.agent_id) + "/" + action, { method: "POST" });
      const payload = await response.json().catch(() => null) as
        | { granted_local_role?: string | null; permission_warning?: string | null; detail?: string } | null;
      if (!response.ok) throw new Error(payload?.detail ?? "Agent status could not be changed.");
      if (payload?.granted_local_role) setPairingFeedback("Agent approved. The " + payload.granted_local_role.toUpperCase() + " endpoint role was granted automatically.");
      else if (payload?.permission_warning) setDeploymentPermissionError(payload.permission_warning);
      await refreshAgents();
    } catch (requestError) {
      setActionError(requestError instanceof Error ? requestError.message : "Agent action failed.");
    } finally {
      setActingAgentId(null);
    }
  }

  async function updateAgentDeploymentPermission(agent: AgentPeer, role: "client" | "server", enabled: boolean) {
    if (agent.status !== "approved") return;
    if (enabled && !window.confirm(
      "Grant " + role.toUpperCase() + " endpoint deployment to " + agent.display_name + "? This is limited to this Manager-owned endpoint."
    )) return;
    const busyKey = agent.agent_id + ":" + role;
    setPermissionChangingAgent(busyKey);
    setDeploymentPermissionError("");
    setActionError("");
    try {
      const response = await panelFetch("/api/agents/" + encodeURIComponent(agent.agent_id) + "/deployment-permission", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled, local_role: role }),
      });
      const payload = await response.json().catch(() => null) as
        | { deployment_prepare_authorized?: boolean; detail?: string } | null;
      if (!response.ok || typeof payload?.deployment_prepare_authorized !== "boolean") {
        throw new Error(payload?.detail ?? "Deployment-role grant could not be changed.");
      }
      setDeploymentPermissions((current) => ({
        ...current,
        [agent.agent_id]: {
          client_role_authorized: role === "client" ? payload.deployment_prepare_authorized! : current[agent.agent_id]?.client_role_authorized ?? false,
          server_role_authorized: role === "server" ? payload.deployment_prepare_authorized! : current[agent.agent_id]?.server_role_authorized ?? false,
        },
      }));
    } catch (requestError) {
      setDeploymentPermissionError(requestError instanceof Error ? requestError.message : "Deployment-role grant could not be changed.");
    } finally {
      setPermissionChangingAgent(null);
    }
  }


  return (
    <section className="agent-management">
      <div className="agent-security-note">
        <ShieldCheck size={18} />
        <div>
          <strong>One-time connection code</strong>
          <p>Create a five-minute code on one Manager and enter it on the other. The panels establish their existing TLS 1.3 Agent trust automatically; private keys stay on their own servers.</p>
        </div>
      </div>

      <div className="agent-wizard-grid agent-quick-wizard">
        <article className="agent-wizard-card">
          <div className="section-title"><span>1 · CREATE A CODE</span><i /></div>
          <h2>Allow another Manager to connect</h2>
          <p>This Manager's current Agent listener is used. Reuse its saved bind address, public address and port when already configured.</p>
          <label>Bind address<input value={listenHost} onChange={(event) => setListenHost(event.target.value)} placeholder="0.0.0.0 or a private interface address" /></label>
          <label>Public address the other Manager can reach<input value={advertisedHost} onChange={(event) => setAdvertisedHost(event.target.value)} placeholder="Public IP or DNS name" /></label>
          <div className="agent-wizard-inline">
            <label>Listener TCP port<input value={listenPort} onChange={(event) => setListenPort(event.target.value)} inputMode="numeric" /></label>
            <label>This Manager's role<select value={endpointRole} onChange={(event) => setEndpointRole(event.target.value as "server" | "client")}><option value="server">Server</option><option value="client">Client</option></select></label>
          </div>
          <button className="primary-button" onClick={() => void createQuickConnectionCode()} disabled={quickConnectionBusy !== "" || !advertisedHost.trim() || !listenPort.trim()}>
            <KeyRound size={15} /> {quickConnectionBusy === "create" ? "Creating code…" : "Create one-time code"}
          </button>
          {quickConnectionCode && (
            <div className="agent-bundle-output">
              <strong>Copy this code to the other Manager</strong>
              <textarea value={quickConnectionCode} readOnly rows={3} onFocus={(event) => event.currentTarget.select()} />
              <button className="secondary-button" onClick={() => void copyBundle(quickConnectionCode, "Connection code")}><Copy size={13} /> Copy code</button>
            </div>
          )}
        </article>

        <article className="agent-wizard-card">
          <div className="section-title"><span>2 · ENTER THE CODE</span><i /></div>
          <h2>Connect this Manager</h2>
          <label>This server's display name<input value={quickConnectionName} onChange={(event) => setQuickConnectionName(event.target.value)} maxLength={64} /></label>
          <label>One-time connection code<textarea value={quickConnectionCodeInput} onChange={(event) => setQuickConnectionCodeInput(event.target.value)} rows={4} placeholder="Paste the WWM1 connection code here" /></label>
          <button className="primary-button" onClick={() => void connectWithQuickCode()} disabled={quickConnectionBusy !== "" || !quickConnectionCodeInput.trim() || !quickConnectionName.trim()}>
            <Network size={15} /> {quickConnectionBusy === "connect" ? "Connecting…" : "Connect securely"}
          </button>
          <p className="agent-transport-note"><LockKeyhole size={15} /> The code is single-use and expires after five minutes. Endpoint roles are inferred automatically. No firewall rules are changed; the selected listener port must already be reachable.</p>
        </article>
      </div>

      <details className="agent-manual-pairing">
        <summary>Manual pairing and recovery (advanced)</summary>
        <p>Use this older copy/paste workflow only for compatibility or troubleshooting.</p>
        <div className="agent-wizard-grid">
        <article className="agent-wizard-card">
          <div className="section-title"><span>1 · RECEIVE A CONNECTION</span><i /></div>
          <h2>Prepare this Manager as the receiving server</h2>
          <p>The Agent listener is configured and started by this panel. Choose the address the other VPS can reach.</p>
          <label>Bind address<input value={listenHost} onChange={(event) => setListenHost(event.target.value)} placeholder="0.0.0.0" /></label>
          <label>Address advertised to the other VPS<input value={advertisedHost} onChange={(event) => setAdvertisedHost(event.target.value)} placeholder="Public IP or VPN DNS" /></label>
          <div className="agent-wizard-inline">
            <label>TCP port<input value={listenPort} onChange={(event) => setListenPort(event.target.value)} inputMode="numeric" /></label>
            <label>Endpoint role<select value={endpointRole} onChange={(event) => setEndpointRole(event.target.value as "server" | "client")}><option value="server">Server endpoint</option><option value="client">Client endpoint</option></select></label>
          </div>
          <label>Invitation lifetime<select value={ttlSeconds} onChange={(event) => setTtlSeconds(Number(event.target.value))}><option value={300}>5 minutes</option><option value={600}>10 minutes</option></select></label>
          <button className="primary-button" onClick={() => void createInvitation()} disabled={inviting || !advertisedHost.trim() || !listenPort.trim()}>
            <KeyRound size={15} /> {inviting ? "Preparing…" : "Prepare listener and create invitation"}
          </button>
          {invitationBundle && (
            <div className="agent-bundle-output">
              <strong>Copy this invitation bundle to the other Manager</strong>
              <textarea value={invitationBundle} readOnly rows={7} onFocus={(event) => event.currentTarget.select()} />
              <button className="secondary-button" onClick={() => void copyBundle(invitationBundle, "Invitation bundle")}><Copy size={13} /> Copy invitation</button>
            </div>
          )}
        </article>

        <article className="agent-wizard-card">
          <div className="section-title"><span>2 · CONNECT TO ANOTHER MANAGER</span><i /></div>
          <h2>Paste the invitation from the other VPS</h2>
          <label>Server name<input value={displayName} onChange={(event) => setDisplayName(event.target.value)} maxLength={64} /></label>
          <label>Invitation bundle<textarea value={invitationBundleInput} onChange={(event) => setInvitationBundleInput(event.target.value)} rows={7} placeholder="Paste the invitation JSON here" /></label>
          <button className="primary-button" onClick={() => void preparePairingRequest()} disabled={pairingBusy === "prepare" || !invitationBundleInput.trim()}>
            <KeyRound size={15} /> {pairingBusy === "prepare" ? "Preparing…" : "Create signed pairing request"}
          </button>
          {requestBundleText && (
            <div className="agent-bundle-output">
              <strong>Copy this request back to the receiving Manager</strong>
              <textarea value={requestBundleText} readOnly rows={7} onFocus={(event) => event.currentTarget.select()} />
              <button className="secondary-button" onClick={() => void copyBundle(requestBundleText, "Pairing request")}><Copy size={13} /> Copy request</button>
            </div>
          )}
        </article>

        <article className="agent-wizard-card">
          <div className="section-title"><span>3 · APPROVE AN INCOMING REQUEST</span><i /></div>
          <h2>Paste the signed request here</h2>
          <p>The request is checked against this Manager's one-time invitation. The Agent remains pending until you approve it below.</p>
          <label>Pairing request bundle<textarea value={acceptBundleText} onChange={(event) => setAcceptBundleText(event.target.value)} rows={7} placeholder="Paste the signed request JSON here" /></label>
          <button className="primary-button" onClick={() => void acceptPairingRequest()} disabled={pairingBusy === "accept" || !acceptBundleText.trim()}>
            <CheckCircle2 size={15} /> {pairingBusy === "accept" ? "Checking…" : "Accept request"}
          </button>
        </article>

        <article className="agent-wizard-card">
          <div className="section-title"><span>4 · COMPLETE THE CONNECTION</span><i /></div>
          <h2>Paste the response from the receiving Manager</h2>
          <p>After the other Manager approves this server, it creates a public certificate package. Paste that package here to save the secure peer profile.</p>
          <label>Connection response bundle<textarea value={responseImportText} onChange={(event) => setResponseImportText(event.target.value)} rows={7} placeholder="Paste the response JSON here" /></label>
          <button className="primary-button" onClick={() => void importConnectionBundle()} disabled={pairingBusy === "import" || !responseImportText.trim()}>
            <Network size={15} /> {pairingBusy === "import" ? "Importing…" : "Save secure connection"}
          </button>
        </article>
        </div>
      </details>

      {copyFeedback && <p className="agent-copy-feedback">{copyFeedback}</p>}
      {pairingFeedback && <div className="agent-success" role="status">{pairingFeedback}</div>}
      {requestResult && <p className="agent-copy-feedback">{requestResult}</p>}
      {actionError && <div className="agent-error" role="alert">{actionError}</div>}

      <div className="agent-list-heading">
        <div>
          <div className="section-title"><span>REGISTERED PEERS</span><i /></div>
          <h2>Agent inventory</h2>
          <p>Approving a panel-created request automatically grants only the endpoint role selected in its invitation.</p>
        </div>
        <button className="secondary-button" onClick={() => void refreshAgents()} disabled={refreshing}>
          <RefreshCw size={13} className={refreshing ? "spin" : ""} /> {refreshing ? "Refreshing…" : "Refresh"}
        </button>
      </div>

      <div className="agent-summary">
        <button className={statusFilter === "all" ? "active" : ""} onClick={() => setStatusFilter("all")}><strong>{counts.all}</strong><span>All Agents</span></button>
        <button className={statusFilter === "pending_approval" ? "active" : ""} onClick={() => setStatusFilter("pending_approval")}><strong>{counts.pending_approval}</strong><span>Pending approval</span></button>
        <button className={statusFilter === "approved" ? "active" : ""} onClick={() => setStatusFilter("approved")}><strong>{counts.approved}</strong><span>Approved</span></button>
        <button className={statusFilter === "revoked" ? "active" : ""} onClick={() => setStatusFilter("revoked")}><strong>{counts.revoked}</strong><span>Revoked</span></button>
      </div>

      {deploymentPermissionError && <div className="agent-error" role="alert"><AlertTriangle size={15} /> <span>{deploymentPermissionError}</span></div>}
      {error && <div className="agent-error" role="alert"><AlertTriangle size={15} /> <span>{error}</span><button className="secondary-button" onClick={() => void refreshAgents()}>Retry</button></div>}
      {loading ? (
        <div className="agent-empty-state">Loading Agent registry…</div>
      ) : visibleAgents.length === 0 ? (
        <div className="agent-empty-state"><Server size={25} /><strong>{statusFilter === "all" ? "No Agents registered yet" : "No Agents in this state"}</strong><p>Create an invitation above, then paste its request into the receiving Manager.</p></div>
      ) : (
        <div className="agent-list">
          {visibleAgents.map((agent) => (
            <article className="agent-card" key={agent.agent_id}>
              <div className="agent-card-top">
                <div className="agent-identity"><div className="agent-avatar"><Fingerprint size={19} /></div><div><strong>{agent.display_name}</strong><span>{agent.agent_id}</span></div></div>
                <span className={"agent-status " + agent.status}>{agent.status === "pending_approval" ? "Pending approval" : agent.status === "approved" ? "Approved" : "Revoked"}</span>
              </div>
              <div className="agent-fingerprint"><span>IDENTITY FINGERPRINT</span><code>{agent.fingerprint}</code></div>
              <div className="agent-card-meta"><span>Registered {new Date(agent.created_at * 1000).toLocaleString()}</span>{agent.approved_at && <span>Approved {new Date(agent.approved_at * 1000).toLocaleString()}</span>}</div>
              {agent.status === "approved" && (
                <div className="agent-deployment-grants">
                  <div><strong>Endpoint role permissions</strong><p>Only the selected local endpoint role may be managed by this paired Manager.</p></div>
                  <label><input type="checkbox" checked={deploymentPermissions[agent.agent_id]?.client_role_authorized ?? false} disabled={loading || refreshing || permissionChangingAgent === agent.agent_id + ":client"} onChange={(event) => void updateAgentDeploymentPermission(agent, "client", event.target.checked)} /> Client endpoint</label>
                  <label><input type="checkbox" checked={deploymentPermissions[agent.agent_id]?.server_role_authorized ?? false} disabled={loading || refreshing || permissionChangingAgent === agent.agent_id + ":server"} onChange={(event) => void updateAgentDeploymentPermission(agent, "server", event.target.checked)} /> Server endpoint</label>
                </div>
              )}
              <div className="agent-card-actions">
                {agent.status === "pending_approval" && <button className="approve-button" onClick={() => void updateAgent(agent, "approve")} disabled={actingAgentId === agent.agent_id}><CheckCircle2 size={13} /> {actingAgentId === agent.agent_id ? "Working…" : "Approve Agent"}</button>}
                {agent.status !== "revoked" && <button className="revoke-button" onClick={() => void updateAgent(agent, "revoke")} disabled={actingAgentId === agent.agent_id}><XCircle size={13} /> Revoke access</button>}
                {agent.status === "approved" && <button className="secondary-button" onClick={() => void issueConnectionBundle(agent)} disabled={pairingBusy === "issue:" + agent.agent_id}><KeyRound size={13} /> {pairingBusy === "issue:" + agent.agent_id ? "Preparing…" : "Create response bundle"}</button>}
              </div>
              {connectionBundles[agent.agent_id] && (
                <div className="agent-bundle-output">
                  <strong>Copy this response to the initiating Manager</strong>
                  <textarea value={connectionBundles[agent.agent_id]} readOnly rows={7} onFocus={(event) => event.currentTarget.select()} />
                  <button className="secondary-button" onClick={() => void copyBundle(connectionBundles[agent.agent_id], "Connection response")}><Copy size={13} /> Copy response</button>
                </div>
              )}
            </article>
          ))}
        </div>
      )}

      <div className="agent-transport-note">
        <LockKeyhole size={15} />
        <p><strong>Protected Agent transport.</strong> The listener uses TLS 1.3 mutual authentication. Only the public invitation, signed request, public client certificate and public CA cross between panels. Agent private keys remain local to each VPS. Allow the chosen listener TCP port from the peer VPS in your provider firewall; the Manager does not change firewall rules.</p>
      </div>
    </section>
  );
}

function DashboardApp({ onLogout, loggingOut, logoutError }: { onLogout: () => void; loggingOut: boolean; logoutError: string }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [apiError, setApiError] = useState("");
  const [runtimeProbe, setRuntimeProbe] = useState<RuntimeProbeResult | null>(null);
  const [runtimeProbeError, setRuntimeProbeError] = useState("");
  const [hostMetrics, setHostMetrics] = useState<HostMetrics | null>(null);
  const [hostMetricsError, setHostMetricsError] = useState("");
  const [hostMetricsLoading, setHostMetricsLoading] = useState(false);
  const [runtimeServices, setRuntimeServices] = useState<RuntimeServiceDiscovery | null>(null);
  const [runtimeServicesError, setRuntimeServicesError] = useState("");
  const [runtimeServicesLoading, setRuntimeServicesLoading] = useState(false);
  const [runtimeConfigReports, setRuntimeConfigReports] = useState<Record<string, RuntimeConfigInspection>>({});
  const [runtimeConfigErrors, setRuntimeConfigErrors] = useState<Record<string, string>>({});
  const [runtimeConfigLoading, setRuntimeConfigLoading] = useState<string | null>(null);
  const [runtimePortReports, setRuntimePortReports] = useState<Record<string, RuntimePortObservation>>({});
  const [runtimePortErrors, setRuntimePortErrors] = useState<Record<string, string>>({});
  const [runtimePortLoading, setRuntimePortLoading] = useState<string | null>(null);
  const [serviceMetricsReports, setServiceMetricsReports] = useState<Record<string, ServiceCgroupMetrics>>({});
  const [serviceMetricsErrors, setServiceMetricsErrors] = useState<Record<string, string>>({});
  const [serviceMetricsLoading, setServiceMetricsLoading] = useState<string | null>(null);
  const [serviceProcessReports, setServiceProcessReports] = useState<Record<string, ServiceProcessMetrics>>({});
  const [serviceProcessErrors, setServiceProcessErrors] = useState<Record<string, string>>({});
  const [serviceProcessLoading, setServiceProcessLoading] = useState<string | null>(null);
  const [runtimeProbing, setRuntimeProbing] = useState(false);
  const [catalogNodes, setCatalogNodes] = useState<CatalogNode[]>([]);
  const [catalogTotal, setCatalogTotal] = useState(0);
  const [catalogLoading, setCatalogLoading] = useState(true);
  const [catalogError, setCatalogError] = useState("");
  const [coreDraft, setCoreDraft] = useState(coreSample);
  const [graphDraft, setGraphDraft] = useState(configSample);
  const [graphIoMessage, setGraphIoMessage] = useState("");
  const [graphIoError, setGraphIoError] = useState("");
  const [graphValidation, setGraphValidation] = useState<GraphValidation | null>(null);
  const [graphValidationError, setGraphValidationError] = useState("");
  const [graphValidating, setGraphValidating] = useState(false);
  const [pairDraft, setPairDraft] = useState(pairSample);
  const [pairValidation, setPairValidation] = useState<PairValidation | null>(null);
  const [pairValidationError, setPairValidationError] = useState("");
  const [pairValidating, setPairValidating] = useState(false);
  const [pairCompileResult, setPairCompileResult] = useState<PairCompileResult | null>(null);
  const [pairCompileError, setPairCompileError] = useState("");
  const [pairCompiling, setPairCompiling] = useState(false);
  const [topologyDraft, setTopologyDraft] = useState<TopologyDraft>(topologyInitial);
  const [topologyBuilding, setTopologyBuilding] = useState(false);
  const [topologyBuildResult, setTopologyBuildResult] = useState<TopologyBuildResult | null>(null);
  const [topologyBuildRequest, setTopologyBuildRequest] = useState<Record<string, unknown> | null>(null);
  const [topologyBuildError, setTopologyBuildError] = useState("");
  const [tunnelWizardMode, setTunnelWizardMode] = useState<"server" | "client">("server");
  const [tunnelWizardServerAddress, setTunnelWizardServerAddress] = useState("");
  const [tunnelWizardServerPort, setTunnelWizardServerPort] = useState(24787);
  const [tunnelWizardDestinationAddress, setTunnelWizardDestinationAddress] = useState("127.0.0.1");
  const [tunnelWizardDestinationPort, setTunnelWizardDestinationPort] = useState(7589);
  const [tunnelWizardClientListenAddress, setTunnelWizardClientListenAddress] = useState("127.0.0.1");
  const [tunnelWizardClientListenPort, setTunnelWizardClientListenPort] = useState(1080);
  const [tunnelWizardCode, setTunnelWizardCode] = useState("");
  const [tunnelWizardBusy, setTunnelWizardBusy] = useState(false);
  const [tunnelWizardError, setTunnelWizardError] = useState("");
  const [tunnelWizardMessage, setTunnelWizardMessage] = useState("");
  const [tunnelWizardServerReady, setTunnelWizardServerReady] = useState(false);
  const [tunnelWizardImported, setTunnelWizardImported] = useState(false);
  const [configRegisteringRole, setConfigRegisteringRole] = useState<"client" | "server" | "">("");
  const [configRegistrationMessage, setConfigRegistrationMessage] = useState("");
  const [configRegistrationError, setConfigRegistrationError] = useState("");
  const [runtimeValidation, setRuntimeValidation] = useState<RuntimePairValidation | null>(null);
  const [runtimeValidationError, setRuntimeValidationError] = useState("");
  const [runtimeValidating, setRuntimeValidating] = useState(false);
  const [deploymentProfiles, setDeploymentProfiles] = useState<DeploymentPeerProfile[]>([]);
  const [deploymentProfilesLoading, setDeploymentProfilesLoading] = useState(false);
  const [deploymentProfilesError, setDeploymentProfilesError] = useState("");
  const [deploymentRemoteProfileId, setDeploymentRemoteProfileId] = useState("");
  const [deploymentLocalRole, setDeploymentLocalRole] = useState<"client" | "server">("client");
  const [skipRuntimeValidationForDeployment, setSkipRuntimeValidationForDeployment] = useState(false);
  const [deploymentBusy, setDeploymentBusy] = useState(false);
  const [deploymentResult, setDeploymentResult] = useState<TwoHostDeploymentResult | null>(null);
  const [deploymentMessage, setDeploymentMessage] = useState("");
  const [deploymentError, setDeploymentError] = useState("");
  const [coreValidation, setCoreValidation] = useState<CoreValidation | null>(null);
  const [coreValidationError, setCoreValidationError] = useState("");
  const [coreValidating, setCoreValidating] = useState(false);
  const [selectedNode, setSelectedNode] = useState("");
  const [selectedNodeSchema, setSelectedNodeSchema] = useState<NodeSchema | null>(null);
  const [nodeSchemaLoading, setNodeSchemaLoading] = useState(false);
  const [nodeSchemaError, setNodeSchemaError] = useState("");
  const [nodeDraft, setNodeDraft] = useState("");
  const [nodeValidation, setNodeValidation] = useState<NodeValidation | null>(null);
  const [nodeValidating, setNodeValidating] = useState(false);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditRetentionDays, setAuditRetentionDays] = useState(90);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState("");
  const [runtimeHostMetrics, setRuntimeHostMetrics] = useState<HostMetrics | null>(null);
  const [runtimeNetworkMetrics, setRuntimeNetworkMetrics] = useState<NetworkMetrics | null>(null);
  const [runtimeNetworkMetricsError, setRuntimeNetworkMetricsError] = useState("");
  const [runtimeOperationsHistory, setRuntimeOperationsHistory] = useState<OperationsHistoryReport | null>(null);
  const [runtimeOperationsError, setRuntimeOperationsError] = useState("");
  const [coreTunnelHistory, setCoreTunnelHistory] = useState<CoreTunnelHistoryGeneration[]>([]);
  const [coreTunnelHistoryError, setCoreTunnelHistoryError] = useState("");
  const [diagnosticsDownloading, setDiagnosticsDownloading] = useState(false);
  const [diagnosticsError, setDiagnosticsError] = useState("");
  const [diagnosticsNotice, setDiagnosticsNotice] = useState("");
  const [runtimeServiceDiscovery, setRuntimeServiceDiscovery] = useState<RuntimeServiceDiscovery | null>(null);
  const [runtimeCoreCgroupMetrics, setRuntimeCoreCgroupMetrics] = useState<ServiceCgroupMetrics | null>(null);
  const [runtimeCoreProcessMetrics, setRuntimeCoreProcessMetrics] = useState<ServiceProcessMetrics | null>(null);
  const [runtimeMetricsLoading, setRuntimeMetricsLoading] = useState(false);
  const [runtimeMetricsError, setRuntimeMetricsError] = useState("");
  const [runtimeMetricsUpdatedAt, setRuntimeMetricsUpdatedAt] = useState<number | null>(null);
  const [backups, setBackups] = useState<ManagerBackup[]>([]);
  const [backupTotal, setBackupTotal] = useState(0);
  const [backupMax, setBackupMax] = useState(50);
  const [backupLoading, setBackupLoading] = useState(false);
  const [backupCreating, setBackupCreating] = useState(false);
  const [backupVerifyingId, setBackupVerifyingId] = useState("");
  const [backupError, setBackupError] = useState("");
  const [backupNotice, setBackupNotice] = useState("");
  const [restoreGuideBackup, setRestoreGuideBackup] = useState<ManagerBackup | null>(null);
  const [activePage, setActivePage] = useState("Dashboard");
  const [selectedTunnelFamily, setSelectedTunnelFamily] = useState<TunnelFamilyChoice | null>(null);
  const advancedTunnelToolsRef = useRef<HTMLDetailsElement>(null);
  const [query, setQuery] = useState("");
  const [family, setFamily] = useState("all");

  function selectTunnelFamily(family: TunnelFamilyChoice) {
    setSelectedTunnelFamily(family);
    if (family === "tcp-stream" || family === "proxy" || family === "datagram") {
      if (advancedTunnelToolsRef.current) advancedTunnelToolsRef.current.open = false;
      return;
    }
    window.requestAnimationFrame(() => {
      const tools = advancedTunnelToolsRef.current;
      if (!tools) return;
      tools.open = true;
      tools.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  useEffect(() => {
    panelFetch("/api/health")
      .then(async (response) => {
        if (!response.ok) throw new Error(`API returned ${response.status}`);
        return (await response.json()) as Health;
      })
      .then(setHealth)
      .catch((error: unknown) =>
        setApiError(error instanceof Error ? error.message : "API unavailable"),
      );
  }, []);

  useEffect(() => {
    panelFetch("/api/catalog/nodes?page_size=100")
      .then(async (response) => {
        if (!response.ok) throw new Error(`Catalog API returned ${response.status}`);
        return (await response.json()) as CatalogResponse;
      })
      .then((payload) => {
        setCatalogNodes(payload.items);
        setCatalogTotal(payload.total);
      })
      .catch((error: unknown) =>
        setCatalogError(error instanceof Error ? error.message : "Catalog unavailable"),
      )
      .finally(() => setCatalogLoading(false));
  }, []);

  useEffect(() => {
    if (activePage === "Backups") void refreshBackups();
  }, [activePage]);
  useEffect(() => {
    if (activePage === "Tunnel Builder") {
      void refreshDeploymentProfiles();
      void refreshDeploymentStatus();
    }
  }, [activePage]);

  async function refreshBackups() {
    setBackupError("");
    setBackupLoading(true);
    try {
      const response = await panelFetch("/api/backups");
      const payload = (await response.json()) as ManagerBackupList;
      if (!response.ok) throw new Error(payload && "detail" in payload ? String(payload.detail) : `Backup API returned ${response.status}`);
      setBackups(payload.items);
      setBackupTotal(payload.total);
      setBackupMax(payload.max_backups);
    } catch (error) {
      setBackupError(error instanceof Error ? error.message : "Manager backups unavailable");
    } finally {
      setBackupLoading(false);
    }
  }

  async function refreshDeploymentProfiles() {
    setDeploymentProfilesLoading(true);
    setDeploymentProfilesError("");
    try {
      const response = await panelFetch("/api/agents/outbound-peers");
      const payload = await response.json() as { profiles?: DeploymentPeerProfile[]; detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? `Paired Manager API returned ${response.status}`);
      const profiles = Array.isArray(payload.profiles) ? payload.profiles : [];
      setDeploymentProfiles(profiles);
      const matching = profiles.filter((profile) =>
        profile.remote_role === (deploymentLocalRole === "client" ? "server" : "client")
      );
      setDeploymentRemoteProfileId((current) =>
        matching.some((profile) => profile.profile_id === current)
          ? current
          : matching[0]?.profile_id ?? ""
      );
    } catch (error) {
      setDeploymentProfilesError(error instanceof Error ? error.message : "Paired Managers are unavailable");
    } finally {
      setDeploymentProfilesLoading(false);
    }
  }

  async function createManagerBackup() {
    setBackupCreating(true);
    setBackupError("");
    setBackupNotice("");
    try {
      const response = await panelFetch("/api/backups", { method: "POST" });
      const result = await response.json() as ManagerBackup & { detail?: string };
      if (!response.ok) throw new Error(result.detail ?? `Backup creation returned ${response.status}`);
      setBackupNotice(`Private backup created: ${result.id}`);
      await refreshBackups();
    } catch (error) {
      setBackupError(error instanceof Error ? error.message : "Manager backup could not be created");
    } finally {
      setBackupCreating(false);
    }
  }

  async function verifyManagerBackup(backupId: string) {
    setBackupVerifyingId(backupId);
    setBackupError("");
    setBackupNotice("");
    try {
      const response = await panelFetch(`/api/backups/${encodeURIComponent(backupId)}/verify`, {
        method: "POST",
      });
      const result = await response.json() as ManagerBackup & { detail?: string };
      if (!response.ok) throw new Error(result.detail ?? `Backup verification returned ${response.status}`);
      setBackups((current) => current.map((item) => item.id === backupId ? { ...item, ...result } : item));
      setBackupNotice(`Integrity verification passed for ${backupId}`);
    } catch (error) {
      setBackupError(error instanceof Error ? error.message : "Manager backup verification failed");
    } finally {
      setBackupVerifyingId("");
    }
  }


  async function downloadDiagnosticsBundle() {
    setDiagnosticsDownloading(true);
    setDiagnosticsError("");
    setDiagnosticsNotice("");
    try {
      const response = await panelFetch("/api/diagnostics/bundle");
      if (!response.ok) {
        let detail = `Diagnostic bundle returned ${response.status}`;
        try {
          const payload = await response.json() as { detail?: string };
          detail = payload.detail ?? detail;
        } catch {
          // Keep the generic HTTP status when the server does not return JSON.
        }
        throw new Error(detail);
      }
      const blob = await response.blob();
      const objectUrl = window.URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = "waterwall-manager-diagnostics.zip";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.URL.revokeObjectURL(objectUrl);
      setDiagnosticsNotice("Sanitized diagnostic bundle prepared.");
    } catch (error) {
      setDiagnosticsError(error instanceof Error ? error.message : "Diagnostic bundle is unavailable");
    } finally {
      setDiagnosticsDownloading(false);
    }
  }

  async function refreshAuditEvents() {
    setAuditError("");
    setAuditLoading(true);
    try {
      const response = await panelFetch("/api/audit?limit=100");
      const payload = (await response.json()) as AuditLogReport;
      if (!response.ok) throw new Error(`Audit log returned ${response.status}`);
      setAuditEvents(payload.items);
      setAuditTotal(payload.total);
      setAuditRetentionDays(payload.retention_days);
    } catch (error) {
      setAuditError(error instanceof Error ? error.message : "Audit log unavailable");
    } finally {
      setAuditLoading(false);
    }
  }

  async function refreshRuntimeMetrics() {
    setRuntimeMetricsLoading(true);
    setRuntimeMetricsError("");
    setRuntimeNetworkMetricsError("");
    try {
      const networkSamplePromise = panelFetch(
        "/api/runtime/network-metrics/sample",
        { method: "POST" },
      ).catch((error) => {
        setRuntimeNetworkMetricsError(
          error instanceof Error ? error.message : "Manager-visible network traffic history is unavailable",
        );
        return null;
      });
      const operationsSamplePromise = panelFetch(
        "/api/runtime/operations/sample",
        { method: "POST" },
      ).catch((error) => {
        setRuntimeOperationsError(
          error instanceof Error ? error.message : "Operational history is unavailable",
        );
        return null;
      });
      const tunnelHistoryPromise = panelFetch("/api/core/tunnels").catch((error) => {
        setCoreTunnelHistoryError(
          error instanceof Error ? error.message : "Configuration history is unavailable",
        );
        return null;
      });
      const [hostResponse, serviceResponse, networkResponse, operationsResponse, tunnelHistoryResponse] = await Promise.all([
        panelFetch("/api/runtime/host-metrics"),
        panelFetch("/api/runtime/services"),
        networkSamplePromise,
        operationsSamplePromise,
        tunnelHistoryPromise,
      ]);
      if (networkResponse) {
        try {
          const networkPayload = await networkResponse.json() as NetworkMetrics & { detail?: string };
          if (!networkResponse.ok) {
            setRuntimeNetworkMetricsError(
              networkPayload.detail ?? `Network counter sample returned ${networkResponse.status}`,
            );
          } else {
            setRuntimeNetworkMetrics(networkPayload);
            setRuntimeNetworkMetricsError("");
          }
        } catch (error) {
          setRuntimeNetworkMetricsError(
            error instanceof Error ? error.message : "Manager-visible network traffic history is unavailable",
          );
        }
      }
      if (operationsResponse) {
        try {
          const operationsPayload = await operationsResponse.json() as OperationsHistoryReport & { detail?: string };
          if (!operationsResponse.ok) {
            setRuntimeOperationsError(
              operationsPayload.detail ?? `Operations history returned ${operationsResponse.status}`,
            );
          } else {
            setRuntimeOperationsHistory(operationsPayload);
            setRuntimeOperationsError("");
          }
        } catch (error) {
          setRuntimeOperationsError(
            error instanceof Error ? error.message : "Operational history is unavailable",
          );
        }
      }
      if (tunnelHistoryResponse) {
        try {
          const tunnelHistoryPayload = await tunnelHistoryResponse.json() as CoreTunnelListReport & { detail?: string };
          if (!tunnelHistoryResponse.ok) {
            setCoreTunnelHistoryError(
              tunnelHistoryPayload.detail ?? `Configuration history returned ${tunnelHistoryResponse.status}`,
            );
          } else {
            setCoreTunnelHistory(tunnelHistoryPayload.history ?? []);
            setCoreTunnelHistoryError("");
          }
        } catch (error) {
          setCoreTunnelHistoryError(
            error instanceof Error ? error.message : "Configuration history is unavailable",
          );
        }
      }
      const hostPayload = await hostResponse.json() as HostMetrics & { detail?: string };
      if (!hostResponse.ok) {
        throw new Error(hostPayload.detail ?? `Host metrics returned ${hostResponse.status}`);
      }
      setRuntimeHostMetrics(hostPayload);

      const servicePayload = await serviceResponse.json() as RuntimeServiceDiscovery & { detail?: string };
      if (!serviceResponse.ok) {
        throw new Error(servicePayload.detail ?? `Service discovery returned ${serviceResponse.status}`);
      }
      setRuntimeServiceDiscovery(servicePayload);

      const ownedCore = servicePayload.services.find((service) =>
        service.unit === "waterwall-manager-core.service" && service.inspection_status === "read"
      );
      setRuntimeCoreCgroupMetrics(null);
      setRuntimeCoreProcessMetrics(null);

      if (ownedCore?.unit) {
        const coreUnit = ownedCore.unit;
        const unitQuery = `?unit=${encodeURIComponent(coreUnit)}`;
        const [cgroupResponse, processResponse, portsResponse] = await Promise.all([
          panelFetch(`/api/runtime/services/metrics${unitQuery}`),
          panelFetch(`/api/runtime/services/process-metrics${unitQuery}`),
          panelFetch(`/api/runtime/services/ports${unitQuery}`),
        ]);
        const cgroupPayload = await cgroupResponse.json() as ServiceCgroupMetrics & { detail?: string };
        if (!cgroupResponse.ok) {
          throw new Error(cgroupPayload.detail ?? `Core cgroup metrics returned ${cgroupResponse.status}`);
        }
        const processPayload = await processResponse.json() as ServiceProcessMetrics & { detail?: string };
        if (!processResponse.ok) {
          throw new Error(processPayload.detail ?? `Core process metrics returned ${processResponse.status}`);
        }
        setRuntimeCoreCgroupMetrics(cgroupPayload);
        setRuntimeCoreProcessMetrics(processPayload);

        const portsPayload = await portsResponse.json() as RuntimePortObservation & { detail?: string };
        if (portsResponse.ok) {
          setRuntimePortReports((previous) => ({ ...previous, [coreUnit]: portsPayload }));
          setRuntimePortErrors((previous) => ({ ...previous, [coreUnit]: "" }));
        } else {
          setRuntimePortErrors((previous) => ({
            ...previous,
            [coreUnit]: portsPayload.detail ?? `Listener observation returned ${portsResponse.status}`,
          }));
        }
      }
      setRuntimeMetricsUpdatedAt(Date.now());
    } catch (error) {
      setRuntimeMetricsError(error instanceof Error ? error.message : "Runtime resource metrics are unavailable");
    } finally {
      setRuntimeMetricsLoading(false);
    }
  }

  useEffect(() => {
    if (activePage !== "Monitoring & Logs") return;
    void refreshAuditEvents();
    void refreshRuntimeMetrics();
    const interval = window.setInterval(() => void refreshRuntimeMetrics(), 15000);
    return () => window.clearInterval(interval);
  }, [activePage]);

  const families = useMemo(
    () => [...new Set(catalogNodes.map((node) => node.family))].sort(),
    [catalogNodes],
  );
  const filteredNodes = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return catalogNodes.filter((node) => {
      const matchesFamily = family === "all" || node.family === family;
      const matchesQuery =
        !normalized ||
        node.type.toLowerCase().includes(normalized) ||
        node.family.toLowerCase().includes(normalized) ||
        node.description.toLowerCase().includes(normalized) ||
        node.common_placement.toLowerCase().includes(normalized) ||
        (node.paired_node ?? "").toLowerCase().includes(normalized);
      return matchesFamily && matchesQuery;
    });
  }, [catalogNodes, family, query]);

  const selectedSection = sections.find((section) => section.title === activePage);
  const monitoredCoreService = runtimeServiceDiscovery?.services.find((service) =>
    service.unit === "waterwall-manager-core.service" && service.inspection_status === "read"
  );
  const monitoredCoreUnit = monitoredCoreService?.unit ?? null;
  const monitoredCorePortReport = monitoredCoreUnit ? runtimePortReports[monitoredCoreUnit] : undefined;
  const monitoredCorePortError = monitoredCoreUnit ? runtimePortErrors[monitoredCoreUnit] : undefined;

  async function openNodeSchema(nodeType: string) {
    setSelectedNode(nodeType);
    setSelectedNodeSchema(null);
    setNodeSchemaError("");
    setNodeValidation(null);
    setNodeDraft(createNodeExample(nodeType));
    setNodeSchemaLoading(true);
    try {
      const response = await panelFetch(`/api/catalog/schemas/${encodeURIComponent(nodeType)}`);
      if (!response.ok) throw new Error(`Schema API returned ${response.status}`);
      setSelectedNodeSchema((await response.json()) as NodeSchema);
    } catch (error) {
      setNodeSchemaError(error instanceof Error ? error.message : "Node schema unavailable");
    } finally {
      setNodeSchemaLoading(false);
    }
  }

  async function validateNodeDraft() {
    setNodeValidation(null);
    setNodeSchemaError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(nodeDraft) as unknown;
    } catch (error) {
      setNodeSchemaError(error instanceof Error ? error.message : "Invalid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setNodeSchemaError("A node configuration must be a JSON object.");
      return;
    }
    setNodeValidating(true);
    try {
      const response = await panelFetch(`/api/validate/node/${encodeURIComponent(selectedNode)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!response.ok) throw new Error(`Node validator returned ${response.status}`);
      setNodeValidation((await response.json()) as NodeValidation);
    } catch (error) {
      setNodeSchemaError(error instanceof Error ? error.message : "Node validation unavailable");
    } finally {
      setNodeValidating(false);
    }
  }

  async function importGraphFile(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (!file) return;

    setGraphIoMessage("");
    setGraphIoError("");
    if (file.size > 5 * 1024 * 1024) {
      setGraphIoError("The selected JSON file is larger than the 5 MiB import limit.");
      input.value = "";
      return;
    }

    try {
      const fileBytes = new Uint8Array(await file.arrayBuffer());
      const originalText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(fileBytes);
      const parsed = JSON.parse(originalText.replace(/^\uFEFF/, "")) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("The WaterWall config root must be a JSON object.");
      }
      if (!Array.isArray((parsed as { nodes?: unknown }).nodes)) {
        throw new Error('The WaterWall config must contain a "nodes" array.');
      }

      // Keep the original text instead of serializing the parsed value.
      // This preserves whitespace, key order, numeric notation and any UTF-8 BOM.
      setGraphDraft(originalText);
      setGraphValidation(null);
      setGraphValidationError("");
      setGraphIoMessage(
        `Imported ${file.name} (${file.size} bytes). JSON formatting and key order were preserved.`,
      );
    } catch (error) {
      setGraphIoError(error instanceof Error ? error.message : "The selected file is not valid WaterWall JSON.");
    } finally {
      input.value = "";
    }
  }

  function exportGraphDraft() {
    setGraphIoMessage("");
    setGraphIoError("");
    try {
      const parsed = JSON.parse(graphDraft.replace(/^\uFEFF/, "")) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("The WaterWall config root must be a JSON object.");
      }
      if (!Array.isArray((parsed as { nodes?: unknown }).nodes)) {
        throw new Error('The WaterWall config must contain a "nodes" array.');
      }
    } catch (error) {
      setGraphIoError(error instanceof Error ? error.message : "Fix the JSON before exporting.");
      return;
    }

    const blob = new Blob([graphDraft], { type: "application/json;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = "waterwall-config.json";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    setGraphIoMessage("Exported the editor text unchanged; formatting and key order were preserved.");
  }

  async function validateConfigDraft() {
    setGraphValidation(null);
    setGraphValidationError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(graphDraft) as unknown;
    } catch (error) {
      setGraphValidationError(error instanceof Error ? error.message : "Invalid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setGraphValidationError("The WaterWall config root must be a JSON object.");
      return;
    }
    setGraphValidating(true);
    try {
      const response = await panelFetch("/api/validate/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!response.ok) throw new Error(`Structure validator returned ${response.status}`);
      setGraphValidation((await response.json()) as GraphValidation);
    } catch (error) {
      setGraphValidationError(error instanceof Error ? error.message : "Structure validation unavailable");
    } finally {
      setGraphValidating(false);
    }
  }

  async function validatePairDraft() {
    setPairValidation(null);
    setPairValidationError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(pairDraft) as unknown;
    } catch (error) {
      setPairValidationError(error instanceof Error ? error.message : "Invalid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setPairValidationError("The pair-validation request root must be a JSON object.");
      return;
    }
    setPairValidating(true);
    try {
      const response = await panelFetch("/api/validate/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!response.ok) throw new Error(`Pair validator returned ${response.status}`);
      setPairValidation((await response.json()) as PairValidation);
    } catch (error) {
      setPairValidationError(error instanceof Error ? error.message : "Pair validation unavailable");
    } finally {
      setPairValidating(false);
    }
  }

  async function compilePairDraft() {
    setPairCompileResult(null);
    setPairCompileError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(pairDraft) as unknown;
    } catch (error) {
      setPairCompileError(error instanceof Error ? error.message : "Invalid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setPairCompileError("The pair compiler request root must be a JSON object.");
      return;
    }
    setPairCompiling(true);
    try {
      const response = await panelFetch("/api/compile/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!response.ok) throw new Error(`Pair compiler returned ${response.status}`);
      setPairCompileResult((await response.json()) as PairCompileResult);
    } catch (error) {
      setPairCompileError(error instanceof Error ? error.message : "Pair compiler unavailable");
    } finally {
      setPairCompiling(false);
    }
  }

  function downloadCompiledArtifact(artifact: ConfigArtifact) {
    const blob = new Blob([JSON.stringify(artifact.config, null, 2) + "\\n"], {
      type: "application/json;charset=utf-8",
    });
    const objectUrl = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = artifact.file_name;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  async function buildTopology() {
    setRuntimeValidation(null);
    setRuntimeValidationError("");
    setTopologyBuildResult(null);
    setTopologyBuildRequest(null);
    setConfigRegistrationMessage("");
    setConfigRegistrationError("");
    setTopologyBuildError("");
    if (topologyDraft.template === "tcp-encrypted" && !topologyDraft.password) {
      setTopologyBuildError("Enter a shared password for the encrypted template.");
      return;
    }
    const request = {
      template: topologyDraft.template,
      client_endpoint: {
        id: topologyDraft.clientEndpointId,
        label: topologyDraft.clientEndpointLabel,
      },
      server_endpoint: {
        id: topologyDraft.serverEndpointId,
        label: topologyDraft.serverEndpointLabel,
      },
      client: {
        listen_address: topologyDraft.clientListenAddress,
        listen_port: topologyDraft.clientListenPort,
        remote_address: topologyDraft.remoteAddress,
        remote_port: topologyDraft.remotePort,
      },
      server: {
        listen_address: topologyDraft.serverListenAddress,
        listen_port: topologyDraft.serverListenPort,
        destination_address: topologyDraft.destinationAddress,
        destination_port: topologyDraft.destinationPort,
      },
      ...(topologyDraft.template === "tcp-encrypted"
        ? {
            encryption: {
              password: topologyDraft.password,
              salt: topologyDraft.salt,
              kdf_iterations: topologyDraft.kdfIterations,
              algorithm: "chacha20-poly1305",
            },
          }
        : {}),
    };
    setTopologyBuildRequest(request);
    setTopologyBuilding(true);
    try {
      const response = await panelFetch("/api/build/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
      });
      if (!response.ok) throw new Error(`Topology builder returned ${response.status}`);
      setTopologyBuildResult((await response.json()) as TopologyBuildResult);
    } catch (error) {
      setTopologyBuildError(error instanceof Error ? error.message : "Topology builder unavailable");
    } finally {
      setTopologyBuilding(false);
    }
  }

  async function createTwoPanelServerTunnel() {
    setTunnelWizardBusy(true);
    setTunnelWizardError("");
    setTunnelWizardMessage("");
    setTunnelWizardCode("");
    setTunnelWizardServerReady(false);
    setTunnelWizardImported(false);
    try {
      if (!tunnelWizardServerAddress.trim()) {
        throw new Error("Enter the public IP address or domain name of this Server.");
      }
      if (!Number.isInteger(tunnelWizardServerPort) || tunnelWizardServerPort < 1 || tunnelWizardServerPort > 65535) {
        throw new Error("Server port must be between 1 and 65535.");
      }
      if (!tunnelWizardDestinationAddress.trim()) {
        throw new Error("Enter the local service address on the Server.");
      }
      if (!Number.isInteger(tunnelWizardDestinationPort) || tunnelWizardDestinationPort < 1 || tunnelWizardDestinationPort > 65535) {
        throw new Error("The local service port must be between 1 and 65535.");
      }

      const password = randomBase64Url(24);
      const salt = randomBase64Url(12);
      const request = {
        template: "tcp-encrypted",
        client_endpoint: { id: "client-endpoint", label: "Client" },
        server_endpoint: { id: "server-endpoint", label: "Server" },
        client: {
          listen_address: "127.0.0.1",
          listen_port: 1080,
          remote_address: tunnelWizardServerAddress.trim(),
          remote_port: tunnelWizardServerPort,
        },
        server: {
          listen_address: "0.0.0.0",
          listen_port: tunnelWizardServerPort,
          destination_address: tunnelWizardDestinationAddress.trim(),
          destination_port: tunnelWizardDestinationPort,
        },
        encryption: {
          password,
          salt,
          kdf_iterations: 12000,
          algorithm: "chacha20-poly1305",
        },
      };
      setTopologyBuildRequest(request);
      setTopologyBuildResult(null);
      setTopologyBuildError("");
      setConfigRegistrationMessage("");
      setConfigRegistrationError("");

      const buildResponse = await panelFetch("/api/build/topology", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
      });
      const buildResult = await buildResponse.json() as TopologyBuildResult & { detail?: string };
      if (!buildResponse.ok) throw new Error(buildResult.detail ?? `Topology builder returned ${buildResponse.status}`);
      setTopologyBuildResult(buildResult);
      if (!buildResult.built || !buildResult.artifacts) {
        const firstIssue = buildResult.errors?.[0]?.message;
        throw new Error(firstIssue ?? buildResult.message ?? "The Server/Client graphs did not pass validation.");
      }

      const exportResponse = await panelFetch("/api/tunnel-bundle/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_config: buildResult.artifacts.client.config,
          server_config: buildResult.artifacts.server.config,
          pairs: buildResult.pair_manifest,
        }),
      });
      const exported = await exportResponse.json() as {
        code?: string;
        detail?: string;
        security_note?: string;
      };
      if (!exportResponse.ok || !exported.code) {
        throw new Error(exported.detail ?? "The Client share code could not be created.");
      }

      const registerResponse = await panelFetch("/api/core/config/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          role: "server",
          topology: request,
          skip_runtime_validation: true,
        }),
      });
      const registered = await registerResponse.json() as {
        detail?: string;
        message?: string;
        registered?: boolean;
        config_id?: string;
      };
      if (!registerResponse.ok || registered.registered !== true) {
        throw new Error(registered.detail ?? registered.message ?? "The Server config could not be registered on this Manager.");
      }

      setTunnelWizardCode(exported.code);
      setConfigRegistrationMessage(
        `Server config registered locally (ID ${registered.config_id ?? "recorded"}). The Client share code is ready.`
      );
      setTunnelWizardMessage("Server config registered. Requesting the local WaterWall Core service to start...");

      const startResponse = await panelFetch("/api/core/service/start", { method: "POST" });
      if (!startResponse.ok) {
        const startResult = await startResponse.json() as { detail?: string };
        setTunnelWizardError(
          "The Server config and share code were created, but WaterWall Core did not start: " +
          (startResult.detail ?? `HTTP ${startResponse.status}`)
        );
        return;
      }
      setTunnelWizardServerReady(true);
      setTunnelWizardMessage(
        `Server config is registered and the local Core start request succeeded. Share the WWM1 code with the Client panel. Make sure TCP port ${tunnelWizardServerPort} is allowed by the Server provider firewall. This confirms only the local Core start request; test traffic from the Client after its setup.`
      );
    } catch (error) {
      setTunnelWizardError(error instanceof Error ? error.message : "The two-panel Server setup failed.");
    } finally {
      setTunnelWizardBusy(false);
    }
  }

  async function importTwoPanelClientTunnel() {
    setTunnelWizardBusy(true);
    setTunnelWizardError("");
    setTunnelWizardMessage("");
    setTunnelWizardImported(false);
    try {
      if (!tunnelWizardCode.trim()) throw new Error("Paste the WWM1 code from the Server panel.");
      if (!Number.isInteger(tunnelWizardClientListenPort) || tunnelWizardClientListenPort < 1 || tunnelWizardClientListenPort > 65535) {
        throw new Error("Client listen port must be between 1 and 65535.");
      }
      const response = await panelFetch("/api/core/config/import-client-bundle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          code: tunnelWizardCode,
          listen_address: tunnelWizardClientListenAddress.trim(),
          listen_port: tunnelWizardClientListenPort,
        }),
      });
      const result = await response.json() as {
        detail?: string;
        message?: string;
        imported?: boolean;
        config_id?: string;
        server?: { address: string; port: number };
      };
      if (!response.ok || result.imported !== true) {
        throw new Error(result.detail ?? result.message ?? "The Client code could not be imported.");
      }

      setTunnelWizardImported(true);
      setTunnelWizardMessage(
        `Client config imported for Server ${result.server?.address ?? "unknown"}:${result.server?.port ?? "?"}. Starting the local WaterWall Core service...`
      );
      const startResponse = await panelFetch("/api/core/service/start", { method: "POST" });
      if (!startResponse.ok) {
        const startResult = await startResponse.json() as { detail?: string };
        setTunnelWizardError(
          "The Client config was imported, but WaterWall Core did not start: " +
          (startResult.detail ?? `HTTP ${startResponse.status}`)
        );
        return;
      }
      setTunnelWizardMessage(
        `Client config registered and the local Core start request succeeded. Local listener: ${tunnelWizardClientListenAddress}:${tunnelWizardClientListenPort}. This confirms local startup, not end-to-end traffic through the remote Server.`
      );
    } catch (error) {
      setTunnelWizardError(error instanceof Error ? error.message : "The Client import failed.");
    } finally {
      setTunnelWizardBusy(false);
    }
  }

  async function copyTunnelWizardCode() {
    if (!tunnelWizardCode) return;
    try {
      await navigator.clipboard.writeText(tunnelWizardCode);
      setTunnelWizardMessage("WWM1 code copied. Send it privately to the Client operator.");
      setTunnelWizardError("");
    } catch {
      setTunnelWizardError("Clipboard access is unavailable in this browser. Select the code box and copy it manually.");
    }
  }

  async function validateTopologyRuntime() {
    const artifacts = topologyBuildResult?.artifacts;
    if (!artifacts) return;
    setRuntimeValidation(null);
    setRuntimeValidationError("");
    setRuntimeValidating(true);
    try {
      const response = await panelFetch("/api/runtime/validate-pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_config: artifacts.client.config,
          server_config: artifacts.server.config,
        }),
      });
      if (!response.ok) throw new Error(`Runtime validator returned ${response.status}`);
      setRuntimeValidation((await response.json()) as RuntimePairValidation);
    } catch (error) {
      setRuntimeValidationError(error instanceof Error ? error.message : "Isolated runtime validation unavailable");
    } finally {
      setRuntimeValidating(false);
    }
  }


  async function refreshDeploymentStatus() {
    let deploymentId = "";
    try {
      deploymentId = window.localStorage.getItem("wwm-last-two-host-deployment") ?? "";
    } catch {
      return;
    }
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(deploymentId)) return;
    try {
      const response = await panelFetch(
        "/api/core/config/deployments/" + encodeURIComponent(deploymentId)
      );
      if (response.status === 404) {
        window.localStorage.removeItem("wwm-last-two-host-deployment");
        return;
      }
      const payload = await response.json() as TwoHostDeploymentResult & { detail?: string };
      if (!response.ok || payload.deployment_id !== deploymentId) {
        throw new Error(payload.detail ?? "Saved deployment status could not be verified.");
      }
      setDeploymentResult(payload);
      if (payload.state === "active") {
        setDeploymentMessage("The latest two-host deployment is active. Both Manager-owned TCP health checks were recorded.");
        setDeploymentError("");
      } else if (payload.state === "rollback_required") {
        setDeploymentError("The previous launch still needs rollback confirmation from one Manager. Retry the exact saved deployment below.");
      } else if (payload.state === "rolled_back") {
        setDeploymentError("The previous launch was rolled back on both Managers; both Core services remain stopped.");
        setDeploymentMessage("");
      }
    } catch (error) {
      setDeploymentError(error instanceof Error ? error.message : "Saved deployment status is unavailable");
    }
  }

  async function createAndLaunchTunnel() {
    if (!topologyBuildResult?.built || !topologyBuildRequest) return;
    const remoteProfile = deploymentProfiles.find((profile) =>
      profile.profile_id === deploymentRemoteProfileId
      && profile.remote_role === (deploymentLocalRole === "client" ? "server" : "client")
    );
    if (!remoteProfile) {
      setDeploymentError("Choose a paired Manager assigned to the opposite endpoint role.");
      return;
    }
    const runtimeSkipWarning = skipRuntimeValidationForDeployment
      ? ` IMPORTANT: isolated WaterWall startup validation will be skipped on BOTH Managers. Graph/pair checks, port checks, deployment verification, health checks and rollback remain enabled, but the generated graph will not have been started in the pre-deploy sandbox.`
      : "";
    const confirmation =
      `Create and launch this two-host tunnel? This starts only the Core services owned by the two selected Managers. ` +
      `Both services must currently be stopped. If either endpoint fails activation or TCP health checks, the Manager will attempt to stop and restore both exact deployment generations. ` +
      `No unrelated tunnels, services or host configurations are changed.` +
      runtimeSkipWarning;
    if (!window.confirm(confirmation)) return;

    setDeploymentBusy(true);
    setDeploymentResult(null);
    setDeploymentError("");
    setDeploymentMessage("");
    const deploymentId = createUuidV4();
    try {
      window.localStorage.setItem("wwm-last-two-host-deployment", deploymentId);
    } catch {
      // The server-side encrypted deployment record remains authoritative if browser storage is unavailable.
    }
    try {
      const response = await panelFetch("/api/core/config/deployment/deploy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          deployment_id: deploymentId,
          topology: topologyBuildRequest,
          local_role: deploymentLocalRole,
          remote_profile_id: remoteProfile.profile_id,
          skip_runtime_validation: skipRuntimeValidationForDeployment,
        }),
      });
      const result = await response.json() as TwoHostDeploymentResult & { detail?: string };
      if (result && typeof result.state === "string") setDeploymentResult(result);
      if (response.ok && result.state === "active") {
        setDeploymentMessage(
          result.runtime_validation_skipped === true
            ? "Tunnel is active on both Manager-owned endpoints. Graph/pair validation, port checks and Manager health checks passed, but isolated WaterWall startup validation was skipped on both Managers."
            : "Tunnel is active on both Manager-owned endpoints. Both local TCP health checks passed."
        );
      } else if (result.state === "rolled_back") {
        setDeploymentError("The launch did not complete. Both Manager-owned endpoints were rolled back and left stopped.");
      } else if (result.state === "rollback_required") {
        setDeploymentError("The launch failed and one endpoint could not yet confirm rollback. Retry rollback below; no unrelated host resources were touched.");
      } else {
        throw new Error(result.detail ?? `Two-host deployment returned ${response.status}`);
      }
    } catch (error) {
      setDeploymentError(error instanceof Error ? error.message : "Two-host tunnel deployment failed");
      void refreshDeploymentStatus();
    } finally {
      setDeploymentBusy(false);
    }
  }

  async function retryDeploymentRollback() {
    const deploymentId = deploymentResult?.deployment_id;
    if (!deploymentId) return;
    setDeploymentBusy(true);
    setDeploymentError("");
    try {
      const response = await panelFetch(
        `/api/core/config/deployments/${encodeURIComponent(deploymentId)}/rollback`,
        { method: "POST" }
      );
      const result = await response.json() as TwoHostDeploymentResult & { detail?: string };
      if (result && typeof result.state === "string") setDeploymentResult(result);
      if (!response.ok || result.state !== "rolled_back") {
        throw new Error(result.detail ?? "The exact deployment rollback is still incomplete.");
      }
      setDeploymentMessage("Rollback is now confirmed on both Manager-owned endpoints. Both services remain stopped.");
    } catch (error) {
      setDeploymentError(error instanceof Error ? error.message : "Automatic rollback retry failed");
    } finally {
      setDeploymentBusy(false);
    }
  }

  async function registerTopologyRole(role: "client" | "server") {
    if (!topologyBuildResult?.built || !topologyBuildRequest) return;
    const label = role === "client" ? "client-role" : "server-role";
    if (!window.confirm(
      "Register only the " + label + " config on this Manager? The server will regenerate and revalidate the blueprint. The Core service will not start, and no remote host or other WaterWall installation will be changed."
    )) return;

    setConfigRegisteringRole(role);
    setConfigRegistrationMessage("");
    setConfigRegistrationError("");
    try {
      const response = await panelFetch("/api/core/config/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role, topology: topologyBuildRequest }),
      });
      const result = await response.json() as {
        detail?: string;
        message?: string;
        port_check?: {
          conflicts?: Array<{ port?: number; bind_address?: string; conflict_type?: string }>;
        };
        registered?: boolean;
        role?: string;
        config_id?: string;
        config_sha256?: string;
        node_count?: number;
        waterwall_version?: string | null;
      };
      if (!response.ok) {
        const ports = result.port_check?.conflicts
          ?.map((item) => [item.bind_address, item.port].filter(Boolean).join(":"))
          .filter(Boolean);
        const portSummary = ports?.length ? " Conflicting selected listener(s): " + ports.join(", ") + "." : "";
        throw new Error((result.message ?? result.detail ?? "Manager-owned config registration failed.") + portSummary);
      }
      if (result.registered !== true || !result.config_id || !result.config_sha256) {
        throw new Error("The Manager returned an incomplete config registration result.");
      }
      setConfigRegistrationMessage(
        "Registered " + label + " config locally. WaterWall " + (result.waterwall_version ?? "version unreported") +
        "; " + (result.node_count ?? 0) + " nodes; ownership ID " + result.config_id +
        ". Core remains stopped until you explicitly start it from WaterWall Core."
      );
    } catch (error) {
      setConfigRegistrationError(error instanceof Error ? error.message : "Manager-owned config registration failed.");
    } finally {
      setConfigRegisteringRole("");
    }
  }

  async function probeRuntime() {
    setRuntimeProbeError("");
    setRuntimeProbing(true);
    try {
      const response = await panelFetch("/api/runtime/probe", { method: "POST" });
      if (!response.ok) throw new Error(`Runtime probe returned ${response.status}`);
      setRuntimeProbe((await response.json()) as RuntimeProbeResult);
    } catch (error) {
      setRuntimeProbeError(error instanceof Error ? error.message : "Runtime probe unavailable");
    } finally {
      setRuntimeProbing(false);
    }
  }

  async function refreshHostMetrics() {
    setHostMetricsError("");
    setHostMetricsLoading(true);
    try {
      const response = await panelFetch("/api/runtime/host-metrics");
      const payload = (await response.json()) as HostMetrics;
      if (!response.ok) throw new Error(payload.reason ?? `Host metrics returned ${response.status}`);
      setHostMetrics(payload);
    } catch (error) {
      setHostMetricsError(
        error instanceof Error ? error.message : "Host resource snapshot unavailable",
      );
    } finally {
      setHostMetricsLoading(false);
    }
  }

  async function discoverRuntimeServices(customOffset = 0, append = false) {
    setRuntimeServicesError("");
    if (!append) setRuntimeServices(null);
    setRuntimeServicesLoading(true);
    try {
      const query = new URLSearchParams({ custom_offset: String(customOffset) });
      const response = await panelFetch(`/api/runtime/services?${query.toString()}`);
      if (!response.ok) throw new Error(`Service discovery returned ${response.status}`);
      const payload = (await response.json()) as RuntimeServiceDiscovery;
      setRuntimeServices((previous) => {
        if (!append || !previous) return payload;

        const merged = [...previous.services];
        const positions = new Map(
          merged.flatMap((service, index) => service.unit ? [[service.unit, index] as const] : []),
        );
        for (const service of payload.services) {
          if (service.unit && positions.has(service.unit)) {
            merged[positions.get(service.unit)!] = service;
          } else {
            if (service.unit) positions.set(service.unit, merged.length);
            merged.push(service);
          }
        }

        const complete = payload.scan?.complete === true;
        const status = complete ? (merged.length > 0 ? "found" : "not_found") : "partial";
        let message = payload.message ?? payload.status;
        if (payload.scan?.custom_units_retry_required) {
          message = `Discovery has inspected ${payload.scan.custom_units_scanned_total} of ${payload.scan.custom_units_available} custom-named service units; retry the current page to repeat incomplete metadata reads.`;
        } else if (payload.scan?.custom_units_has_more) {
          message = `Discovered ${merged.length} unique WaterWall service(s) so far. More custom-named services remain to scan.`;
        } else if (complete) {
          message = `Discovery completed: ${merged.length} unique WaterWall service(s) found.`;
        }

        return { ...payload, status, message, services: merged };
      });
    } catch (error) {
      setRuntimeServicesError(
        error instanceof Error ? error.message : "Systemd service discovery unavailable",
      );
    } finally {
      setRuntimeServicesLoading(false);
    }
  }

  async function inspectRuntimeServiceConfig(unit: string) {
    setRuntimeConfigLoading(unit);
    setRuntimeConfigErrors((previous) => ({ ...previous, [unit]: "" }));
    try {
      const query = new URLSearchParams({ unit });
      const response = await panelFetch(`/api/runtime/services/config?${query.toString()}`);
      const payload = (await response.json()) as RuntimeConfigInspection & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? `Config inspection returned ${response.status}`);
      setRuntimeConfigReports((previous) => ({ ...previous, [unit]: payload }));
    } catch (error) {
      setRuntimeConfigErrors((previous) => ({
        ...previous,
        [unit]: error instanceof Error ? error.message : "Config inspection unavailable",
      }));
    } finally {
      setRuntimeConfigLoading(null);
    }
  }

  async function observeRuntimeServicePorts(unit: string) {
    setRuntimePortLoading(unit);
    setRuntimePortErrors((previous) => ({ ...previous, [unit]: "" }));
    try {
      const query = new URLSearchParams({ unit });
      const response = await panelFetch(`/api/runtime/services/ports?${query.toString()}`);
      const payload = (await response.json()) as RuntimePortObservation & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? `Port observation returned ${response.status}`);
      setRuntimePortReports((previous) => ({ ...previous, [unit]: payload }));
    } catch (error) {
      setRuntimePortErrors((previous) => ({
        ...previous,
        [unit]: error instanceof Error ? error.message : "Listener port observation unavailable",
      }));
    } finally {
      setRuntimePortLoading(null);
    }
  }

  async function inspectRuntimeServiceMetrics(unit: string) {
    setServiceMetricsLoading(unit);
    setServiceMetricsErrors((previous) => ({ ...previous, [unit]: "" }));
    try {
      const query = new URLSearchParams({ unit });
      const response = await panelFetch(`/api/runtime/services/metrics?${query.toString()}`);
      const payload = (await response.json()) as ServiceCgroupMetrics & { reason?: string };
      if (!response.ok) throw new Error(payload.reason ?? `Service metrics returned ${response.status}`);
      setServiceMetricsReports((previous) => ({ ...previous, [unit]: payload }));
    } catch (error) {
      setServiceMetricsErrors((previous) => ({
        ...previous,
        [unit]: error instanceof Error ? error.message : "Service cgroup metrics unavailable",
      }));
    } finally {
      setServiceMetricsLoading(null);
    }
  }

  async function inspectRuntimeServiceProcess(unit: string) {
    setServiceProcessLoading(unit);
    setServiceProcessErrors((previous) => ({ ...previous, [unit]: "" }));
    try {
      const query = new URLSearchParams({ unit });
      const response = await panelFetch("/api/runtime/services/process-metrics?" + query.toString());
      const payload = (await response.json()) as ServiceProcessMetrics & { detail?: string };
      if (!response.ok) throw new Error(payload.detail ?? payload.reason ?? ("Process metrics returned " + response.status));
      setServiceProcessReports((previous) => ({ ...previous, [unit]: payload }));
    } catch (error) {
      setServiceProcessErrors((previous) => ({
        ...previous,
        [unit]: error instanceof Error ? error.message : "Main-process metrics unavailable",
      }));
    } finally {
      setServiceProcessLoading(null);
    }
  }

  async function validateCoreDraft() {
    setCoreValidation(null);
    setCoreValidationError("");
    let parsed: unknown;
    try {
      parsed = JSON.parse(coreDraft) as unknown;
    } catch (error) {
      setCoreValidationError(error instanceof Error ? error.message : "Invalid JSON");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setCoreValidationError("The core.json root must be a JSON object.");
      return;
    }
    setCoreValidating(true);
    try {
      const response = await panelFetch("/api/validate/core", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (!response.ok) throw new Error(`Validator API returned ${response.status}`);
      setCoreValidation((await response.json()) as CoreValidation);
    } catch (error) {
      setCoreValidationError(error instanceof Error ? error.message : "Validation API unavailable");
    } finally {
      setCoreValidating(false);
    }
  }

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Cable size={21} /></div>
          <div><strong>WaterWall</strong><span>MANAGER</span></div>
        </div>
        <div className="side-label">CONTROL PANEL</div>
        <nav>
          {sections.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.title;
            return (
              <button
                className={`nav-item ${active ? "active" : ""}`}
                key={item.title}
                onClick={() => setActivePage(item.title)}
                aria-current={active ? "page" : undefined}
              >
                <Icon size={18} />
                <span>{item.title}</span>
                {active && <span className="nav-dot" />}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="secure-line"><ShieldCheck size={16} /> Single-admin design</div>
          <div className="version">Foundation v0.1.0</div>
        </div>
      </aside>

      <section className="content">
        <header className="topbar">
          <div className="breadcrumb">Workspace <ArrowRight size={13} /> <b>{activePage}</b></div>
          <div className="top-actions">
            <span className="mode"><Globe size={14} /> HTTP panel mode</span>
            <button className="icon-button" aria-label="Help"><CircleHelp size={18} /></button>
            <button className="secondary-button logout-button" onClick={onLogout} disabled={loggingOut}>
              <LogOut size={14} /> {loggingOut ? "Signing out…" : "Sign out"}
            </button>
            <div className="avatar">A</div>
          </div>
        </header>

        <div className="page">
          {logoutError && <div className="auth-error" role="alert">{logoutError}</div>}
          <div className="page-heading">
            <div>
              <div className="eyebrow">NETWORK CONTROL CENTER</div>
              <h1>{activePage === "Dashboard" ? "Overview" : activePage}</h1>
              <p>{selectedSection?.detail}</p>
            </div>
            {activePage === "Dashboard" && (
              <button
                className="primary-button"
                onClick={() => setActivePage("Tunnel Builder")}
              >
                <GitBranch size={16} /> Open Tunnel Builder <ArrowRight size={14} />
              </button>
            )}
          </div>

          <div className="notice">
            <LockKeyhole size={18} />
            <div>
              <strong>Read-only host inspection</strong>
              <p>Existing WaterWall installations remain outside Manager ownership and are never adopted or controlled. The WaterWall Core page manages only a separate Core installation created by this Manager.</p>
            </div>
          </div>

          {activePage === "Dashboard" && (
            <>
              <div className="section-title"><span>LOCAL HOST</span><i /></div>
              <div className="stats-grid">
                <article className="stat-card">
                  <div className="stat-top"><span>API STATUS</span><Activity size={17} /></div>
                  <div className="stat-value">{health?.status === "ok" ? "Online" : "—"}</div>
                  <div className="stat-foot">{health ? "Local API responding" : apiError || "Waiting for API"}</div>
                </article>
                <article className="stat-card runtime-stat-card">
                  <div className="stat-top"><span>WATERWALL CORE</span><Network size={17} /></div>
                  <div className="stat-value muted-value">
                    {runtimeProbe?.status === "ready"
                      ? `v${runtimeProbe.probe.version}`
                      : runtimeProbe
                        ? runtimeProbe.status.replaceAll("_", " ")
                        : "Not probed"}
                  </div>
                  <div className="stat-foot">
                    {runtimeProbe?.binary?.path ?? "Local runtime has not been probed"}
                  </div>
                  <button className="runtime-probe-button" onClick={probeRuntime} disabled={runtimeProbing}>
                    <TerminalSquare size={13} /> {runtimeProbing ? "Probing..." : "Probe WaterWall"}
                  </button>
                  {runtimeProbeError && <p className="runtime-probe-error">{runtimeProbeError}</p>}
                </article>
                <article className="stat-card">
                  <div className="stat-top"><span>HOST MEMORY</span><Cpu size={17} /></div>
                  <div className="stat-value muted-value">
                    {hostMetrics?.host?.memory_used_percent != null
                      ? `${hostMetrics.host.memory_used_percent.toFixed(1)}%`
                      : "—"}
                  </div>
                  <div className="stat-foot">
                    {hostMetrics?.host
                      ? `${formatBytes(hostMetrics.host.memory_available_bytes)} available`
                      : "Refresh the read-only host snapshot"}
                  </div>
                </article>
              </div>

              <section className="runtime-probe-report host-metrics-report">
                <div className="runtime-probe-report-heading">
                  <div>
                    <div className="eyebrow">READ-ONLY HOST SNAPSHOT</div>
                    <h2>Host and Manager resources</h2>
                    <p>Point-in-time procfs and cgroup-v2 metrics. No commands are run and no service state is changed.</p>
                  </div>
                  {hostMetrics && (
                    <span className={`runtime-state-pill ${hostMetrics.status === "complete" ? "ready" : "unknown"}`}>
                      {hostMetrics.status.replaceAll("_", " ")}
                    </span>
                  )}
                  <button
                    className="runtime-probe-button"
                    onClick={() => void refreshHostMetrics()}
                    disabled={hostMetricsLoading}
                  >
                    <Activity size={13} />
                    {hostMetricsLoading ? "Reading..." : "Refresh snapshot"}
                  </button>
                </div>
                {hostMetricsError && <p className="runtime-probe-error">{hostMetricsError}</p>}
                {hostMetrics?.reason && <p className="runtime-probe-error">{hostMetrics.reason}</p>}
                {hostMetrics && (
                  <>
                    <div className="runtime-config-summary host-metrics-summary">
                      <div><strong>{hostMetrics.host?.cpu_logical_count ?? "—"}</strong><span>Host logical CPUs</span></div>
                      <div><strong>{hostMetrics.host?.load_average_1m_5m_15m?.[0]?.toFixed(2) ?? "—"}</strong><span>Load average · 1 min</span></div>
                      <div><strong>{formatUptime(hostMetrics.host?.uptime_seconds)}</strong><span>Host uptime</span></div>
                      <div><strong>{hostMetrics.host?.memory_used_percent != null ? `${hostMetrics.host.memory_used_percent.toFixed(1)}%` : "—"}</strong><span>Host RAM used</span></div>
                    </div>
                    <div className="runtime-probe-metadata host-metrics-details">
                      <div><span>Host RAM</span><code>{formatBytes(hostMetrics.host?.memory_used_bytes)} / {formatBytes(hostMetrics.host?.memory_total_bytes)}</code></div>
                      <div><span>Host RAM available</span><code>{formatBytes(hostMetrics.host?.memory_available_bytes)}</code></div>
                      <div><span>Host load · 1 / 5 / 15 min</span><code>{hostMetrics.host?.load_average_1m_5m_15m?.map((value) => value.toFixed(2)).join(" / ") ?? "—"}</code></div>
                      <div><span>Manager cgroup CPU</span><code>{hostMetrics.cgroup?.cpu_quota_available ? `${hostMetrics.cgroup.effective_cpu_cores ?? "—"} cores effective` : "Not exposed"}</code></div>
                      <div><span>Manager cgroup CPU quota</span><code>{hostMetrics.cgroup?.cpu_quota_available ? hostMetrics.cgroup.cpu_quota_cores == null ? "Unlimited" : `${hostMetrics.cgroup.cpu_quota_cores} cores` : "Not exposed"}</code></div>
                      <div><span>Manager cgroup RAM</span><code>{hostMetrics.cgroup?.memory_metrics_available ? `${formatBytes(hostMetrics.cgroup.memory_current_bytes)} / ${hostMetrics.cgroup.memory_limit_bytes == null ? "unlimited" : formatBytes(hostMetrics.cgroup.memory_limit_bytes)}` : "Not exposed"}</code></div>
                      <div><span>Manager process RSS</span><code>{hostMetrics.manager_process?.available ? formatBytes(hostMetrics.manager_process.vmrss_bytes) : "Not exposed"}</code></div>
                      <div><span>Manager process threads</span><code>{hostMetrics.manager_process?.threads ?? "—"}</code></div>
                      <div><span>Manager open file descriptors</span><code>{hostMetrics.manager_process?.open_file_descriptors ?? "—"} / {hostMetrics.manager_process?.open_file_limit_unlimited ? "unlimited" : hostMetrics.manager_process?.open_file_limit ?? "—"}</code></div>
                    </div>
                    {hostMetrics.limitations?.map((item, index) => (
                      <p className="runtime-config-warning" key={index}>{item}</p>
                    ))}
                  </>
                )}
              </section>

              {runtimeProbe && (
                <section className="runtime-probe-report">
                  <div className="runtime-probe-report-heading">
                    <div>
                      <div className="eyebrow">LOCAL RUNTIME DISCOVERY</div>
                      <h2>{runtimeProbe.status === "ready" ? "WaterWall executable detected" : "Runtime probe report"}</h2>
                      <p>{runtimeProbe.platform.system} · {runtimeProbe.platform.machine} · {runtimeProbe.probe.message}</p>
                    </div>
                    <span className={`runtime-state-pill ${runtimeProbe.status === "ready" ? "ready" : "unknown"}`}>
                      {runtimeProbe.status.replaceAll("_", " ")}
                    </span>
                  </div>
                  {runtimeProbe.binary && (
                    <div className="runtime-probe-metadata">
                      <div><span>Binary path</span><code>{runtimeProbe.binary.path ?? runtimeProbe.binary.configured_or_candidate_path}</code></div>
                      {runtimeProbe.probe.version && <div><span>Detected version</span><strong>{runtimeProbe.probe.version}</strong></div>}
                      {runtimeProbe.binary.mode && <div><span>File mode</span><strong>{runtimeProbe.binary.mode}</strong></div>}
                      {runtimeProbe.binary.size_bytes !== undefined && <div><span>Binary size</span><strong>{runtimeProbe.binary.size_bytes.toLocaleString()} bytes</strong></div>}
                    </div>
                  )}
                  {runtimeProbe.errors.length > 0 && (
                    <div className="validation-list">
                      <h3><XCircle size={14} /> Discovery issues</h3>
                      {runtimeProbe.errors.map((item, index) => (
                        <div className="validation-item error" key={`${item.code}-${index}`}>
                          <code>{item.code}</code><span>{item.message}</span>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="runtime-validation-boundary">
                    <strong>Config runtime validation is not enabled</strong>
                    <p>{runtimeProbe.runtime_validation.reason}</p>
                    <p>Node and algorithm support remain unknown. This probe ran only <code>--version</code>; it did not load a config, start a listener, or change system settings.</p>
                  </div>
                </section>
              )}
              {runtimeProbeError && (
                <div className="validation-error">
                  <XCircle size={17} /><div><strong>Runtime probe failed</strong><p>{runtimeProbeError}</p></div>
                </div>
              )}

              <section className="runtime-probe-report">
                <div className="runtime-probe-report-heading">
                  <div>
                    <div className="eyebrow">SYSTEMD DISCOVERY · READ ONLY</div>
                    <h2>Existing WaterWall services</h2>
                    <p>Reads service status, dependencies, restart policy and last exit metadata. It never runs ExecStart or changes a unit.</p>
                  </div>
                  <button
                    className="runtime-probe-button"
                    onClick={() => void discoverRuntimeServices()}
                    disabled={runtimeServicesLoading}
                  >
                    <Server size={13} />
                    {runtimeServicesLoading ? "Inspecting..." : "Discover services"}
                  </button>
                </div>
                {runtimeServicesError && (
                  <div className="validation-error">
                    <XCircle size={16} /><div><strong>Service discovery failed</strong><p>{runtimeServicesError}</p></div>
                  </div>
                )}
                {runtimeServices && (
                  <>
                    <div className="runtime-validation-boundary">
                      <strong>{runtimeServices.message ?? runtimeServices.reason ?? runtimeServices.status.replaceAll("_", " ")}</strong>
                      <p>
                        {runtimeServices.read_only
                          ? "Read-only inspection completed. No WaterWall service was started, stopped, restarted or reconfigured."
                          : "No service operation was performed."}
                      </p>
                      {runtimeServices.scan && (
                        <p>
                          Direct name/description matches: {runtimeServices.scan.direct_units_scanned} of {runtimeServices.scan.direct_units_available}.
                          Custom-named services: {runtimeServices.scan.custom_units_scanned_total} of {runtimeServices.scan.custom_units_available}
                          (this page: {runtimeServices.scan.custom_units_scanned}).
                        </p>
                      )}
                      {runtimeServices.scan?.direct_units_truncated && (
                        <p>More than 32 direct name/description matches were found; this request displays the first 32.</p>
                      )}
                      {runtimeServices.scan && (runtimeServices.scan.custom_units_has_more || runtimeServices.scan.custom_units_retry_required) && (
                        <button
                          className="secondary-button runtime-scan-more"
                          onClick={() => void discoverRuntimeServices(
                            runtimeServices.scan?.custom_units_next_offset ?? runtimeServices.scan?.custom_units_offset ?? 0,
                            true,
                          )}
                          disabled={runtimeServicesLoading}
                        >
                          <RefreshCw size={13} className={runtimeServicesLoading ? "spin" : ""} />
                          {runtimeServices.scan.custom_units_retry_required
                            ? "Retry current scan page"
                            : `Scan next ${runtimeServices.scan.max_custom_units} services`}
                        </button>
                      )}
                    </div>
                    {runtimeServices.services.map((service, index) => (
                      <article className="runtime-service-card" key={service.unit ?? `service-${index}`}>
                        <div className="runtime-service-card-heading">
                          <div>
                            <strong>{service.unit ?? "Discovery limit"}</strong>
                            <p>{service.description ?? service.inspection_status.replaceAll("_", " ")}</p>
                            {service.template && (
                              <p className="runtime-service-template-meta">
                                {service.template.kind === "instance" ? "Instance of" : "Template"} {service.template.template_unit}
                                {service.template.instance_name ? ` · ${service.template.instance_name}` : ""}
                                {service.template.fragment_is_template ? " · template unit file" : ""}
                              </p>
                            )}
                          </div>
                          <span className={`runtime-state-pill ${service.active_state === "active" ? "ready" : "unknown"}`}>
                            {service.active_state ?? service.inspection_status}
                          </span>
                        </div>
                        {service.inspection_status === "read" && service.hardening && (
                          <section className="runtime-hardening-report">
                            <div className="runtime-hardening-heading">
                              <strong>Systemd isolation properties</strong>
                              <span>{service.hardening.checked_count} known · {service.hardening.enabled_count} enabled · {service.hardening.disabled_count} disabled</span>
                            </div>
                            <div className="runtime-hardening-grid">
                              {Object.entries(service.hardening.checks).map(([key, value]) => (
                                <div key={key}>
                                  <span>{key.replaceAll("_", " ")}</span>
                                  <code className={value === true ? "enabled" : value === false ? "disabled" : "unknown"}>
                                    {value === true ? "enabled" : value === false ? "disabled" : "unknown"}
                                  </code>
                                </div>
                              ))}
                              <div><span>Protect system</span><code>{service.hardening.protect_system ?? "unknown"}</code></div>
                              <div><span>Protect home</span><code>{service.hardening.protect_home ?? "unknown"}</code></div>
                              <div><span>Allowed address families</span><code>{service.hardening.restrict_address_families?.join(", ") ?? "unknown"}</code></div>
                            </div>
                            <p>These are reported systemd settings only, not a security score or proof of effective isolation.</p>
                          </section>
                        )}
                        {service.inspection_status === "read" && service.dependencies && (
                          <section className="runtime-dependency-report">
                            <div className="runtime-hardening-heading">
                              <strong>Systemd dependencies &amp; last exit</strong>
                              <span>{service.dependencies.complete ? "Dependency metadata complete" : "Some dependency metadata is unavailable or filtered"}</span>
                            </div>
                            <div className="runtime-dependency-status-grid">
                              <div><span>Restart policy</span><code>{service.restart_policy?.mode ?? "unknown"}</code></div>
                              <div><span>Restart delay</span><code>{service.restart_policy?.delay ?? "unknown"}</code></div>
                              <div><span>Last result</span><code>{service.last_exit?.result ?? "unknown"}</code></div>
                              <div><span>Main-process exit status</span><code>{service.last_exit?.status ?? "unknown"}</code></div>
                            </div>
                            <div className="runtime-dependency-grid">
                              {[
                                { label: "Requires", units: service.dependencies.requires },
                                { label: "Wants", units: service.dependencies.wants },
                                { label: "After", units: service.dependencies.after },
                                { label: "Before", units: service.dependencies.before },
                                { label: "Part of", units: service.dependencies.part_of },
                              ].map(({ label, units }) => (
                                <div key={label}>
                                  <span>{label}</span>
                                  <div className="runtime-dependency-values">
                                    {units === null ? (
                                      <code>unknown</code>
                                    ) : units.length ? (
                                      units.map((unit) => <code key={unit}>{unit}</code>)
                                    ) : (
                                      <code>none</code>
                                    )}
                                  </div>
                                </div>
                              ))}
                            </div>
                            <p>Dependency links show systemd requirement and ordering relationships; they do not prove that linked units are healthy. Exit information is the last metadata reported by systemd; unknown values are not inferred.</p>
                          </section>
                        )}
                        {service.inspection_status === "read" && (
                          <div className="runtime-probe-metadata">
                            {service.binary_path && <div><span>Executable</span><code>{service.binary_path}</code></div>}
                            {service.config_path && <div><span>Config file</span><code>{service.config_path}</code></div>}
                            {service.config_root && <div><span>Config directory</span><code>{service.config_root}</code></div>}
                            {service.working_directory && <div><span>Working directory</span><code>{service.working_directory}</code></div>}
                            {service.fragment_path && <div><span>Unit file</span><code>{service.fragment_path}</code></div>}
                            {service.unit_file_state && <div><span>Enabled state</span><strong>{service.unit_file_state}</strong></div>}
                            {service.match_reason && <div><span>Detected by</span><strong>{service.match_reason.replaceAll("_", " ")}</strong></div>}
                            {service.user && <div><span>Run as user</span><strong>{service.user}</strong></div>}
                          </div>
                        )}
                        {service.unit && service.inspection_status === "read" && !service.control_group && (
                          <p className="runtime-config-warning">systemd did not expose a ControlGroup path for this unit; service-level cgroup metrics are unavailable.</p>
                        )}
                        {service.unit && service.inspection_status === "read" && !service.control_group && (
                          <p className="runtime-config-warning">systemd did not expose a ControlGroup path for this unit; service-level cgroup metrics are unavailable.</p>
                        )}
                        {service.unit && service.control_group && (
                          <button
                            className="runtime-probe-button runtime-config-inspect-button"
                            onClick={() => void inspectRuntimeServiceMetrics(service.unit!)}
                            disabled={serviceMetricsLoading === service.unit}
                          >
                            <Activity size={13} />
                            {serviceMetricsLoading === service.unit ? "Reading service cgroup..." : "Inspect WaterWall resources"}
                          </button>
                        )}
                        {service.unit && serviceMetricsErrors[service.unit] && (
                          <div className="runtime-probe-error">{serviceMetricsErrors[service.unit]}</div>
                        )}
                        {service.unit && service.inspection_status === "read" && (
                          <button
                            className="runtime-probe-button runtime-config-inspect-button"
                            onClick={() => void inspectRuntimeServiceProcess(service.unit!)}
                            disabled={serviceProcessLoading === service.unit}
                          >
                            <Activity size={13} />
                            {serviceProcessLoading === service.unit ? "Reading main process..." : "Inspect main-process metrics"}
                          </button>
                        )}
                        {service.unit && serviceProcessErrors[service.unit] && (
                          <div className="runtime-probe-error">{serviceProcessErrors[service.unit]}</div>
                        )}
                        {service.unit && serviceProcessReports[service.unit] && (
                          <div className="runtime-port-report service-process-report">
                            {(() => {
                              const report = serviceProcessReports[service.unit!];
                              return (
                                <>
                                  <div className="runtime-config-report-heading">
                                    <div>
                                      <strong>WaterWall main-process resources</strong>
                                      <p>{report.scope} · cumulative counters</p>
                                    </div>
                                    <span className={"runtime-state-pill " + (report.status === "complete" ? "ready" : "unknown")}>
                                      {report.status.replaceAll("_", " ")}
                                    </span>
                                  </div>
                                  <div className="runtime-config-summary">
                                    <div><strong>{report.cpu.total_seconds != null ? report.cpu.total_seconds.toFixed(2) + " s" : "—"}</strong><span>Main-process CPU time</span></div>
                                    <div><strong>{formatBytes(report.memory.rss_bytes)}</strong><span>Resident memory</span></div>
                                    <div><strong>{report.threads.current ?? "—"}</strong><span>Main-process threads</span></div>
                                    <div><strong>{report.io.read_bytes != null ? formatBytes(report.io.read_bytes) : "—"}</strong><span>Storage bytes read</span></div>
                                  </div>
                                  <div className="runtime-probe-metadata host-metrics-details">
                                    <div><span>CPU user / system</span><code>{report.cpu.user_seconds == null ? "—" : report.cpu.user_seconds.toFixed(2) + " s"} / {report.cpu.system_seconds == null ? "—" : report.cpu.system_seconds.toFixed(2) + " s"}</code></div>
                                    <div><span>RSS peak</span><code>{formatBytes(report.memory.peak_rss_bytes)}</code></div>
                                    <div><span>Virtual memory</span><code>{formatBytes(report.memory.virtual_bytes)}</code></div>
                                    <div><span>Storage read / written</span><code>{report.io.read_bytes == null ? "—" : formatBytes(report.io.read_bytes)} / {report.io.write_bytes == null ? "—" : formatBytes(report.io.write_bytes)}</code></div>
                                    <div><span>Logical I/O read / written</span><code>{report.io.read_chars == null ? "—" : formatBytes(report.io.read_chars)} / {report.io.write_chars == null ? "—" : formatBytes(report.io.write_chars)}</code></div>
                                    <div><span>I/O calls read / write</span><code>{report.io.read_calls ?? "—"} / {report.io.write_calls ?? "—"}</code></div>
                                  </div>
                                  {report.reason && <p className="runtime-config-warning">{report.reason}</p>}
                                  {report.limitations.map((limitation, index) => (
                                    <p className="runtime-config-warning" key={index}>{limitation}</p>
                                  ))}
                                </>
                              );
                            })()}
                          </div>
                        )}
                        {service.unit && serviceMetricsReports[service.unit] && (
                          <div className="runtime-port-report service-cgroup-report">
                            {(() => {
                              const report = serviceMetricsReports[service.unit!];
                              return (
                                <>
                                  <div className="runtime-config-report-heading">
                                    <div>
                                      <strong>WaterWall service resources</strong>
                                      <p>systemd cgroup v{report.cgroup_version?.replace("v", "") ?? "?"} · includes descendants</p>
                                    </div>
                                    <span className={`runtime-state-pill ${report.status === "complete" ? "ready" : "unknown"}`}>
                                      {report.status.replaceAll("_", " ")}
                                    </span>
                                  </div>
                                  <div className="runtime-config-summary">
                                    <div><strong>{report.cpu.quota_available ? report.cpu.quota_cores == null ? "∞" : report.cpu.quota_cores : "—"}</strong><span>Local CPU quota · cores</span></div>
                                    <div><strong>{formatDurationUsec(report.cpu.usage_usec)}</strong><span>Cumulative CPU</span></div>
                                    <div><strong>{report.memory.usage_percent != null ? `${report.memory.usage_percent.toFixed(1)}%` : "—"}</strong><span>Memory limit used</span></div>
                                    <div><strong>{report.processes.current ?? "—"}</strong><span>Tasks in cgroup</span></div>
                                  </div>
                                  <div className="runtime-probe-metadata host-metrics-details">
                                    <div><span>Local cgroup RAM</span><code>{formatBytes(report.memory.current_bytes)} / {report.memory.limit_available ? report.memory.limit_bytes == null ? "unlimited" : formatBytes(report.memory.limit_bytes) : "limit unavailable"}</code></div>
                                    <div><span>Service RAM peak</span><code>{formatBytes(report.memory.peak_bytes)}</code></div>
                                    <div><span>CPU user / system</span><code>{formatDurationUsec(report.cpu.user_usec)} / {formatDurationUsec(report.cpu.system_usec)}</code></div>
                                    <div><span>CPU throttled</span><code>{report.cpu.nr_throttled ?? "—"} periods · {formatDurationUsec(report.cpu.throttled_usec)}</code></div>
                                    <div><span>Local task limit</span><code>{report.processes.limit_unlimited ? "unlimited" : report.processes.limit_available ? report.processes.limit ?? "—" : "unavailable"}</code></div>
                                    <div><span>Memory OOM kills</span><code>{report.memory.events.oom_kill ?? "—"}</code></div>
                                  </div>
                                  {report.reason && <p className="runtime-config-warning">{report.reason}</p>}
                                  {report.limitations.map((limitation, index) => (
                                    <p className="runtime-config-warning" key={index}>{limitation}</p>
                                  ))}
                                </>
                              );
                            })()}
                          </div>
                        )}
                        {service.unit && service.config_path && (
                          <button
                            className="runtime-probe-button runtime-config-inspect-button"
                            onClick={() => void inspectRuntimeServiceConfig(service.unit!)}
                            disabled={runtimeConfigLoading === service.unit}
                          >
                            <FileSearch size={13} />
                            {runtimeConfigLoading === service.unit ? "Reading config..." : "Inspect config safely"}
                          </button>
                        )}
                        {service.unit && runtimeConfigErrors[service.unit] && (
                          <div className="runtime-probe-error">{runtimeConfigErrors[service.unit]}</div>
                        )}
                        {service.unit && service.config_path && (
                          <button
                            className="runtime-probe-button runtime-config-inspect-button"
                            onClick={() => void observeRuntimeServicePorts(service.unit!)}
                            disabled={runtimePortLoading === service.unit}
                          >
                            <Network size={13} />
                            {runtimePortLoading === service.unit ? "Reading socket tables..." : "Observe listener ports"}
                          </button>
                        )}
                        {service.unit && runtimePortErrors[service.unit] && (
                          <div className="runtime-probe-error">{runtimePortErrors[service.unit]}</div>
                        )}
                        {service.unit && runtimePortReports[service.unit] && (
                          <div className="runtime-port-report">
                            {(() => {
                              const report = runtimePortReports[service.unit!];
                              return (
                                <>
                                  <div className="runtime-config-report-heading">
                                    <div>
                                      <strong>Listener socket observation</strong>
                                      <p>{report.status.replaceAll("_", " ")} · owner attribution not attempted</p>
                                    </div>
                                    <span className={`runtime-state-pill ${report.status === "complete" ? "ready" : "unknown"}`}>
                                      {report.status.replaceAll("_", " ")}
                                    </span>
                                  </div>
                                  <div className="runtime-config-summary">
                                    <div><strong>{report.summary.listeners_checked}</strong><span>Listener ports checked</span></div>
                                    <div><strong>{report.summary.listeners_with_observed_ports}</strong><span>Port present</span></div>
                                    <div><strong>{report.summary.listeners_without_observed_ports}</strong><span>Not observed</span></div>
                                    <div><strong>{report.summary.listeners_partial + report.summary.listeners_unavailable}</strong><span>Incomplete</span></div>
                                  </div>
                                  {report.listeners.map((item, index) => (
                                    <div className="runtime-port-entry" key={`${item.node_index ?? index}-${item.port_field}-${index}`}>
                                      <div className="runtime-config-node-heading">
                                        <strong>#{item.node_index ?? "?"} · {item.node_type} · {item.protocol.toUpperCase()}</strong>
                                        <span className={`runtime-port-presence ${item.presence}`}>
                                          {item.presence.replaceAll("_", " ")}
                                        </span>
                                      </div>
                                      <div className="runtime-port-entry-details">
                                        {item.bind_addresses.length > 0 && (
                                          <div><span>Configured bind address</span><code>{item.bind_addresses.join(", ")}</code></div>
                                        )}
                                        <div>
                                          <span>Configured {item.port_field}</span>
                                          <code>
                                            {item.port_kind === "single"
                                              ? item.configured_port
                                              : item.port_kind === "list"
                                                ? item.configured_ports?.join(", ")
                                                : item.configured_range?.join("–")}
                                          </code>
                                        </div>
                                        <div>
                                          <span>Socket table</span>
                                          <code>{item.socket_table_status.replaceAll("_", " ")}</code>
                                        </div>
                                        {item.observed_port_count > 0 && (
                                          <div>
                                            <span>Observed local port(s)</span>
                                            <code>{item.observed_ports.join(", ")}{item.observed_port_count > item.observed_ports.length ? " …" : ""}</code>
                                          </div>
                                        )}
                                      </div>
                                    </div>
                                  ))}
                                  {report.warnings.map((warning, warningIndex) => (
                                    <p className="runtime-config-warning" key={warningIndex}>{warning}</p>
                                  ))}
                                </>
                              );
                            })()}
                          </div>
                        )}
                        {service.unit && runtimeConfigReports[service.unit] && (
                          <div className="runtime-config-report">
                            {(() => {
                              const report = runtimeConfigReports[service.unit!];
                              return (
                                <>
                                  <div className="runtime-config-report-heading">
                                    <div>
                                      <strong>Redacted config inspection</strong>
                                      <p>{report.core_config ?? "Core config"} · {report.status.replaceAll("_", " ")}</p>
                                    </div>
                                    <span className={`runtime-state-pill ${report.complete ? "ready" : "unknown"}`}>
                                      {report.complete ? "Complete" : "Partial"}
                                    </span>
                                  </div>
                                  <div className="runtime-config-summary">
                                    <div><strong>{report.summary.files_read}/{report.summary.files_referenced}</strong><span>JSON files read</span></div>
                                    <div><strong>{report.summary.nodes}</strong><span>Nodes</span></div>
                                    <div><strong>{report.summary.listeners}</strong><span>Listeners</span></div>
                                    <div><strong>{report.summary.connectors}</strong><span>Connectors</span></div>
                                  </div>
                                  <div className="runtime-config-graph-summary">
                                    <strong>Graph checks</strong>
                                    <span>{report.summary.graphs_valid} valid · {report.summary.graphs_invalid} invalid · {report.summary.graphs_unavailable} unavailable</span>
                                    <span>{report.summary.graph_errors} errors · {report.summary.graph_warnings} warnings · {report.files.reduce((total, file) => total + file.graph_validation.schema_nodes_checked, 0)} schemas checked</span>
                                  </div>
                                  {report.files.map((file) => (
                                    <div className="runtime-config-file" key={file.index}>
                                      <div className="runtime-config-file-heading">
                                        <strong>Node config {file.index}</strong>
                                        <span>{file.status.replaceAll("_", " ")} · {file.node_count} nodes · {file.edge_count} links</span>
                                      </div>
                                      <div className={`runtime-config-graph-state ${file.graph_validation.valid === true && file.graph_validation.complete ? "valid" : file.graph_validation.valid === false && file.graph_validation.complete ? "invalid" : "unknown"}`}>
                                        {file.graph_validation.checked
                                          ? file.graph_validation.complete
                                            ? file.graph_validation.valid ? "Structure valid" : `Structure errors · ${file.graph_validation.errors} errors`
                                            : "Graph check partial"
                                          : "Graph check unavailable"}
                                        {file.graph_validation.warnings > 0 && ` · ${file.graph_validation.warnings} warnings`}
                                      </div>
                                      {file.nodes.map((node) => (
                                        <div className="runtime-config-node" key={`${file.index}-${node.index}`}>
                                          <div className="runtime-config-node-heading">
                                            <strong>#{node.index} · {node.type}</strong>
                                            <span>{node.kind} · {node.role}</span>
                                          </div>
                                          <div className="runtime-config-safe-fields">
                                            {node.settings.addresses?.map((address, addressIndex) => (
                                              <div key={`a-${addressIndex}`}><span>{address.field}</span><code>{address.host}</code></div>
                                            ))}
                                            {node.settings.ports?.map((port, portIndex) => (
                                              <div key={`p-${portIndex}`}><span>{port.field}</span><code>{port.port ?? (port.ports ? port.ports.join(", ") : port.range?.join("–") ?? "—")}</code></div>
                                            ))}
                                            {Object.entries(node.settings.protocols ?? {}).map(([key, value]) => (
                                              <div key={key}><span>{key}</span><code>{value}</code></div>
                                            ))}
                                            {Object.entries(node.settings.flags ?? {}).map(([key, value]) => (
                                              <div key={key}><span>{key}</span><code>{value ? "yes" : "no"}</code></div>
                                            ))}
                                            {Object.entries(node.settings.numeric ?? {}).map(([key, value]) => (
                                              <div key={key}><span>{key}</span><code>{value}</code></div>
                                            ))}
                                          </div>
                                        </div>
                                      ))}
                                    </div>
                                  ))}
                                  {report.warnings.map((warning, warningIndex) => (
                                    <p className="runtime-config-warning" key={warningIndex}>{warning}</p>
                                  ))}
                                </>
                              );
                            })()}
                          </div>
                        )}
                      </article>
                    ))}
                    {runtimeServices.limitations && (
                      <div className="runtime-validation-boundary">
                        <strong>Discovery limitations</strong>
                        {runtimeServices.limitations.map((item, index) => <p key={index}>{item}</p>)}
                      </div>
                    )}
                  </>
                )}
              </section>

              <div className="section-title"><span>MANAGEMENT MODULES</span><i /></div>
              <div className="module-grid">
                {sections.slice(1).map((item) => {
                  const Icon = item.icon;
                  return (
                    <button className="module-card" key={item.title} onClick={() => setActivePage(item.title)}>
                      <div className="module-icon"><Icon size={19} /></div>
                      <div><strong>{item.title}</strong><p>{item.detail}</p></div>

                    </button>
                  );
                })}
              </div>
            </>
          )}

          {activePage === "Node Catalog" && (
            <>
              <div className="catalog-summary">
                <div><strong>{catalogTotal}</strong><span>documented node types</span></div>
                <div><strong>{families.length}</strong><span>node families</span></div>
                <div><strong>{catalogNodes.filter((node) => node.paired_node).length}</strong><span>paired node roles</span></div>
                <div><strong>{catalogNodes.filter((node) => node.schema_status === "reference-extracted").length}</strong><span>schemas extracted</span></div>
              </div>
              <div className="catalog-toolbar">
                <input
                  aria-label="Search node catalog"
                  placeholder="Search node name, family or pair..."
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                />
                <select aria-label="Filter node family" value={family} onChange={(event) => setFamily(event.target.value)}>
                  <option value="all">All families</option>
                  {families.map((item) => <option value={item} key={item}>{item}</option>)}
                </select>
                <span className="result-count">{filteredNodes.length} / {catalogTotal}</span>
              </div>
              <div className="catalog-grid">
                {catalogLoading && <div className="empty-state">Loading official catalog…</div>}
                {catalogError && <div className="empty-state">Catalog API unavailable: {catalogError}</div>}
                {!catalogLoading && !catalogError && filteredNodes.map((node) => (
                  <article className="node-card" key={node.type}>
                    <div className="node-card-top">
                      <strong>{node.type}</strong>
                      <span className="schema-pending">{node.schema_status.replaceAll("-", " ").toUpperCase()}</span>
                    </div>
                    <div className="node-family">{node.family}</div>
                    <p className="node-description">{node.description}</p>
                    {node.paired_node && <div className="node-pair">Paired with <b>{node.paired_node}</b></div>}
                    <a href={node.documentation_url} target="_blank" rel="noreferrer">Official node reference <ArrowRight size={12} /></a>
                    {node.schema_status === "reference-extracted" ? (
                      <button className="schema-open-button" onClick={() => void openNodeSchema(node.type)}>
                        Inspect fields and JSON <ArrowRight size={12} />
                      </button>
                    ) : (
                      <span className="schema-unavailable">Per-node schema not extracted yet</span>
                    )}
                  </article>
                ))}
                {!catalogLoading && !catalogError && filteredNodes.length === 0 && <div className="empty-state">No nodes match this filter.</div>}
              </div>
              {selectedNode && (
                <section className="node-schema-workbench">
                  <div className="node-schema-heading">
                    <div>
                      <div className="eyebrow">REFERENCE SCHEMA WORKBENCH</div>
                      <h2>{selectedNode}</h2>
                      <p>
                        Documentation v{selectedNodeSchema?.["x-waterwall"].documentation_version ?? "—"}
                        {selectedNodeSchema?.["x-waterwall"].paired_node
                          ? ` · Paired with ${selectedNodeSchema["x-waterwall"].paired_node}`
                          : ""}
                      </p>
                    </div>
                    <button className="secondary-button" onClick={() => {
                      setSelectedNode("");
                      setSelectedNodeSchema(null);
                      setNodeValidation(null);
                      setNodeSchemaError("");
                    }}>Close</button>
                  </div>
                  {nodeSchemaLoading && <div className="empty-state">Loading reference schema…</div>}
                  {nodeSchemaError && <div className="validation-error"><XCircle size={16} /><div><strong>Schema / validation error</strong><p>{nodeSchemaError}</p></div></div>}
                  {selectedNodeSchema && (
                    <>
                      <div className="node-schema-meta">
                        <span>Top-level required: <b>{selectedNodeSchema.required?.join(", ") || "none"}</b></span>
                        <span>Settings required: <b>{selectedNodeSchema.properties.settings?.required?.join(", ") || "none / optional"}</b></span>
                        <span className="runtime-note-inline">Runtime probe still required</span>
                      </div>
                      {(selectedNodeSchema.properties.settings?.["x-waterwall-validation"]?.length ?? 0) > 0 && (
                        <div className="schema-validation-notes">
                          <strong>Conditional and cross-field rules</strong>
                          <ul>
                            {selectedNodeSchema.properties.settings["x-waterwall-validation"]?.map((note) => (
                              <li key={note}>{note}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {(selectedNodeSchema["x-waterwall"].notes?.length ?? 0) > 0 && (
                        <div className="schema-validation-notes">
                          <strong>Placement and compatibility</strong>
                          <ul>
                            {selectedNodeSchema["x-waterwall"].notes?.map((note) => (
                              <li key={note}>{note}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      <div className="node-fields-grid">
                        {Object.entries(selectedNodeSchema.properties.settings?.properties ?? {}).map(([fieldName, field]) => {
                          const required = selectedNodeSchema.properties.settings?.required?.includes(fieldName) ?? false;
                          return (
                            <article className="node-field-card" key={fieldName}>
                              <div className="node-field-head">
                                <code>settings.{fieldName}</code>
                                <span className={required ? "field-required" : "field-optional"}>{required ? "REQUIRED" : "OPTIONAL"}</span>
                              </div>
                              <div className="node-field-type">{schemaFieldType(field)}</div>
                              {field.description && <p>{field.description}</p>}
                              {schemaFieldSummary(field).map((detail) => <div className="node-field-detail" key={detail}>{detail}</div>)}
                            </article>
                          );
                        })}
                      </div>
                      <div className="node-config-grid">
                        <div className="core-editor-panel">
                          <div className="editor-label"><TerminalSquare size={15} /> {selectedNode} JSON <span>EXPERT JSON</span></div>
                          <textarea
                            className="json-editor node-json-editor"
                            aria-label="Node JSON editor"
                            spellCheck={false}
                            value={nodeDraft}
                            onChange={(event) => {
                              setNodeDraft(event.target.value);
                              setNodeValidation(null);
                              setNodeSchemaError("");
                            }}
                          />
                          <div className="core-editor-actions">
                            <button className="primary-button" onClick={() => void validateNodeDraft()} disabled={nodeValidating}>
                              <CheckCircle2 size={15} /> {nodeValidating ? "Validating..." : "Validate node"}
                            </button>
                            <button className="secondary-button" onClick={() => {
                              setNodeDraft(createNodeExample(selectedNode));
                              setNodeValidation(null);
                              setNodeSchemaError("");
                            }}>Reset example</button>
                          </div>
                        </div>
                        <aside className="validation-panel">
                          <div className="validation-title">Node validation report</div>
                          {!nodeValidation && !nodeSchemaError && (
                            <div className="validation-empty">
                              <CircleHelp size={22} />
                              <p>Review the documented options, edit the JSON, then run schema and cross-field validation.</p>
                            </div>
                          )}
                          {nodeValidation && (
                            <>
                              <div className={`validation-state ${nodeValidation.valid ? "valid" : "invalid"}`}>
                                {nodeValidation.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                                <strong>{nodeValidation.valid ? "Reference checks passed" : "Validation errors found"}</strong>
                              </div>
                              <p className="validation-message">{nodeValidation.message}</p>
                              {nodeValidation.errors.length > 0 && (
                                <div className="validation-list">
                                  <h3><XCircle size={14} /> Errors ({nodeValidation.errors.length})</h3>
                                  {nodeValidation.errors.map((item, index) => (
                                    <div className="validation-item error" key={`${item.path}-${index}`}>
                                      <code>{item.path}</code><span>{item.message}</span>
                                    </div>
                                  ))}
                                </div>
                              )}
                              {nodeValidation.warnings.length > 0 && (
                                <div className="validation-list">
                                  <h3><AlertTriangle size={14} /> Warnings ({nodeValidation.warnings.length})</h3>
                                  {nodeValidation.warnings.map((item, index) => (
                                    <div className="validation-item warning" key={`${item.path}-${index}`}>
                                      <code>{item.path}</code><span>{item.message}</span>
                                    </div>
                                  ))}
                                </div>
                              )}
                              {nodeValidation.runtime_validation_required && (
                                <div className="runtime-note">This confirms reference-schema compatibility only. The installed WaterWall binary has not been probed.</div>
                              )}
                            </>
                          )}
                        </aside>
                      </div>
                      <p className="core-editor-footnote">This workbench does not save or deploy. Unknown keys are preserved in Expert JSON; live changes wait for authenticated deployment, backup and rollback.</p>
                    </>
                  )}
                </section>
              )}
              <p className="catalog-footnote">
                Inventory is sourced from the official WaterWall documentation. A node is not ready for deployment until its exact settings schema and support by the installed core are verified.
              </p>
            </>
          )}

          {activePage === "Core Settings" && (
            <section className="core-editor">
              <div className="core-editor-heading">
                <div>
                  <h2>core.json editor</h2>
                  <p>Process-wide logs, workers, memory tuning, DNS and config file paths.</p>
                </div>
                <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/CORE-SETTINGS.md" target="_blank" rel="noreferrer">
                  Settings reference <ArrowRight size={13} />
                </a>
              </div>
              <div className="core-editor-grid">
                <div className="core-editor-panel">
                  <div className="editor-label"><TerminalSquare size={15} /> core.json <span>STRICT JSON</span></div>
                  <textarea
                    className="json-editor"
                    aria-label="core.json editor"
                    spellCheck={false}
                    value={coreDraft}
                    onChange={(event) => {
                      setCoreDraft(event.target.value);
                      setCoreValidation(null);
                      setCoreValidationError("");
                    }}
                  />
                  <div className="core-editor-actions">
                    <button className="primary-button" onClick={validateCoreDraft} disabled={coreValidating}>
                      <CheckCircle2 size={15} /> {coreValidating ? "Validating..." : "Validate core.json"}
                    </button>
                    <button className="secondary-button" onClick={() => {
                      setCoreDraft(coreSample);
                      setCoreValidation(null);
                      setCoreValidationError("");
                    }}>
                      Reset sample
                    </button>
                  </div>
                </div>
                <aside className="validation-panel">
                  <div className="validation-title">Validation report</div>
                  {!coreValidation && !coreValidationError && (
                    <div className="validation-empty">
                      <CircleHelp size={22} />
                      <p>Run validation to check documented field types, ranges, enums and nested settings.</p>
                    </div>
                  )}
                  {coreValidationError && (
                    <div className="validation-error">
                      <XCircle size={17} />
                      <div><strong>Could not validate</strong><p>{coreValidationError}</p></div>
                    </div>
                  )}
                  {coreValidation && (
                    <>
                      <div className={`validation-state ${coreValidation.valid ? "valid" : "invalid"}`}>
                        {coreValidation.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                        <strong>{coreValidation.valid ? "Documented checks passed" : "Validation errors found"}</strong>
                      </div>
                      <p className="validation-message">{coreValidation.message}</p>
                      {coreValidation.errors.length > 0 && (
                        <div className="validation-list">
                          <h3><XCircle size={14} /> Errors ({coreValidation.errors.length})</h3>
                          {coreValidation.errors.map((item, index) => (
                            <div className="validation-item error" key={`${item.path}-${index}`}>
                              <code>{item.path}</code><span>{item.message}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {coreValidation.warnings.length > 0 && (
                        <div className="validation-list">
                          <h3><AlertTriangle size={14} /> Warnings ({coreValidation.warnings.length})</h3>
                          {coreValidation.warnings.map((item, index) => (
                            <div className="validation-item warning" key={`${item.path}-${index}`}>
                              <code>{item.path}</code><span>{item.message}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {coreValidation.runtime_validation_required && (
                        <div className="runtime-note">This only checks documented constraints. It does not execute WaterWall or confirm support in the installed binary.</div>
                      )}
                    </>
                  )}
                </aside>
              </div>
              <p className="core-editor-footnote">This expert editor validates documented Core settings only. Coordinated two-host tunnel deployment is available in Tunnel Builder after both endpoint Managers are paired and the required role grants are configured.</p>
            </section>
          )}

          {activePage === "Tunnel Builder" && (
            <section className="core-editor graph-editor">
              <div className="core-editor-heading">
                <div>
                  <h2>Create a WaterWall tunnel</h2>
                  <p>Choose a tunnel type and enter only the connection details. Full graph editing and multi-host controls are grouped under Advanced tools below.</p>
                </div>
                <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/ARCHITECTURE.md" target="_blank" rel="noreferrer">
                  Architecture and deployment rules <ArrowRight size={13} />
                </a>
              </div>
              <section className="tunnel-family-picker" aria-labelledby="tunnel-family-heading">
                <div className="tunnel-family-picker-heading">
                  <span className="tunnel-family-step">STEP 1 · CHOOSE A TUNNEL FAMILY</span>
                  <h3 id="tunnel-family-heading">What do you want to connect?</h3>
                  <p>Start with the type of traffic or network. The panel only opens a guided setup where a reviewed template exists.</p>
                </div>
                <div className="tunnel-family-grid">
                  <button type="button" className={`tunnel-family-card${selectedTunnelFamily === "tcp-stream" ? " selected" : ""}`} aria-pressed={selectedTunnelFamily === "tcp-stream"} onClick={() => selectTunnelFamily("tcp-stream")}>
                    <Cable size={20} />
                    <span><strong>TCP service forwarding</strong><small>Carry a local TCP service or build an RTMP / RTMPS transport between two Managers.</small></span>
                    <em>Guided setup</em>
                  </button>
                  <button type="button" className={`tunnel-family-card${selectedTunnelFamily === "proxy" ? " selected" : ""}`} aria-pressed={selectedTunnelFamily === "proxy"} onClick={() => selectTunnelFamily("proxy")}>
                    <Globe size={20} />
                    <span><strong>Application proxy</strong><small>Local SOCKS5 / HTTP or remote VLESS / VMess / Trojan over verified TLS.</small></span>
                    <em>Guided setup</em>
                  </button>
                  <button type="button" className={`tunnel-family-card${selectedTunnelFamily === "datagram" ? " selected" : ""}`} aria-pressed={selectedTunnelFamily === "datagram"} onClick={() => selectTunnelFamily("datagram")}>
                    <Activity size={20} />
                    <span><strong>UDP / datagram traffic</strong><small>Guided QUIC, KCP, UDP-over-TCP, ENet and GNS templates. RTMP / RTMPS uses TCP and is in the TCP family.</small></span>
                    <em>Guided setup</em>
                  </button>
                  <button type="button" className={`tunnel-family-card${selectedTunnelFamily === "network" ? " selected" : ""}`} aria-pressed={selectedTunnelFamily === "network"} onClick={() => selectTunnelFamily("network")}>
                    <Network size={20} />
                    <span><strong>Reverse tunnel and network links</strong><small>Guided TCP Reverse, Half-Duplex and ConnectionStripe Multi-Path templates. WireGuard, TUN and packet/Router graphs remain in Advanced graphs.</small></span>
                    <em>Guided reverse + advanced</em>
                  </button>
                  <button type="button" className={`tunnel-family-card${selectedTunnelFamily === "custom" ? " selected" : ""}`} aria-pressed={selectedTunnelFamily === "custom"} onClick={() => selectTunnelFamily("custom")}>
                    <Blocks size={20} />
                    <span><strong>Custom graph</strong><small>Build a specialist WaterWall graph from the full node catalogue.</small></span>
                    <em>Advanced editor</em>
                  </button>
                </div>
                {selectedTunnelFamily && (
                  <div className="tunnel-family-selection" role="status">
                    {selectedTunnelFamily === "tcp-stream" && <><strong>TCP guided setup selected.</strong> Choose the guided stream composer, the separate quick encrypted TCP preset, or the RTMP / RTMPS transport template below.</>}
                    {selectedTunnelFamily === "proxy" && <><strong>Local application proxy selected.</strong> Choose SOCKS5 or HTTP/CONNECT for a local-only proxy, or create a remote VLESS/VMess/Trojan TLS exit or the VMess over WebSocket/TLS option. Remote templates keep unauthenticated SOCKS5 input on loopback and use protocol-specific credentials.</>}
                    {selectedTunnelFamily === "datagram" && <><strong>Guided UDP transport selected.</strong> Choose QUIC, KCP, UDP-over-TCP, ENet or GNS below to generate and validate a matching Client and Server pair.</>}
                    {selectedTunnelFamily === "network" && <><strong>Guided TCP Reverse, Half-Duplex and Multi-Path setup are available below.</strong> WireGuard, TUN/raw-socket and packet/Router topologies remain in Advanced Graph Editor.</>}
                    {selectedTunnelFamily === "custom" && <><strong>Custom graph selected.</strong> The full node catalogue and graph editor are available in Advanced tools.</>}
                  </div>
                )}
              </section>
              {selectedTunnelFamily === "proxy" && <><LocalProxyBuilder apiFetch={panelFetch} /><VlessTunnelBuilder apiFetch={panelFetch} /><VmessTunnelBuilder apiFetch={panelFetch} /><TrojanTunnelBuilder apiFetch={panelFetch} /><HttpWebSocketTunnelBuilder apiFetch={panelFetch} /></>}
              {selectedTunnelFamily === "datagram" && <DatagramTunnelBuilder apiFetch={panelFetch} />}
              {selectedTunnelFamily === "network" && <><ReverseTunnelBuilder apiFetch={panelFetch} /><HalfDuplexTunnelBuilder apiFetch={panelFetch} /><MultiPathTunnelBuilder apiFetch={panelFetch} /><WireGuardTunnelBuilder apiFetch={panelFetch} /><PacketAdapterRouterBuilder apiFetch={panelFetch} /></>}
              {selectedTunnelFamily === "tcp-stream" && (
                <>
                  <ModularTunnelBuilder apiFetch={panelFetch} />
                  <RtmpTunnelBuilder apiFetch={panelFetch} />
                  <div id="quick-encrypted-tcp" className="topology-builder-block tunnel-share-wizard">
                <div className="core-editor-heading">
                  <div>
                    <h2>Quick encrypted TCP tunnel</h2>
                    <p>This is the fastest ready-made path for encrypted TCP forwarding. It is one option, not the only tunnel model; use the guided builder above for other stream modules and the advanced graph tools for UDP, packet, proxy and custom layouts.</p>
                  </div>
                  <span className="tunnel-wizard-version">WWM1 · Base64URL</span>
                </div>

                <div className="tunnel-wizard-role-switch" role="group" aria-label="Choose this Manager's tunnel role">
                  <button
                    type="button"
                    className={tunnelWizardMode === "server" ? "selected" : ""}
                    aria-pressed={tunnelWizardMode === "server"}
                    onClick={() => {
                      setTunnelWizardMode("server");
                      setTunnelWizardError("");
                      setTunnelWizardMessage("");
                    }}
                  >
                    <Server size={15} /> This panel is the Server (foreign)
                  </button>
                  <button
                    type="button"
                    className={tunnelWizardMode === "client" ? "selected" : ""}
                    aria-pressed={tunnelWizardMode === "client"}
                    onClick={() => {
                      setTunnelWizardMode("client");
                      setTunnelWizardError("");
                      setTunnelWizardMessage("");
                    }}
                  >
                    <Cable size={15} /> This panel is the Client (Iran)
                  </button>
                </div>

                {tunnelWizardMode === "server" ? (
                  <div className="tunnel-wizard-layout">
                    <div className="agent-wizard-card">
                      <div className="agent-list-heading">
                        <div>
                          <h3>1. Configure this Server</h3>
                          <p>Only enter the public connection and the local service that this Server should reach.</p>
                        </div>
                        <span className="agent-status approved">SERVER</span>
                      </div>
                      <label className="topology-field">
                        Public IP address or domain of this Server
                        <input
                          value={tunnelWizardServerAddress}
                          onChange={(event) => setTunnelWizardServerAddress(event.target.value)}
                          placeholder="e.g. 203.0.113.20"
                          autoComplete="url"
                        />
                      </label>
                      <div className="agent-wizard-inline">
                        <label className="topology-field">
                          WaterWall Server port
                          <input
                            type="number"
                            min="1"
                            max="65535"
                            value={tunnelWizardServerPort}
                            onChange={(event) => setTunnelWizardServerPort(Number(event.target.value))}
                          />
                        </label>
                        <label className="topology-field">
                          Local service address
                          <input
                            value={tunnelWizardDestinationAddress}
                            onChange={(event) => setTunnelWizardDestinationAddress(event.target.value)}
                          />
                        </label>
                        <label className="topology-field">
                          Local service port
                          <input
                            type="number"
                            min="1"
                            max="65535"
                            value={tunnelWizardDestinationPort}
                            onChange={(event) => setTunnelWizardDestinationPort(Number(event.target.value))}
                          />
                        </label>
                      </div>
                      <p className="topology-hint">
                        Example: use 127.0.0.1 and the local port of your service. Only the WaterWall Server data port above must be reachable from the Client; this wizard does not open firewall ports.
                      </p>
                      <button
                        type="button"
                        className="primary-button"
                        onClick={createTwoPanelServerTunnel}
                        disabled={tunnelWizardBusy}
                      >
                        <ShieldCheck size={15} />
                        {tunnelWizardBusy ? "Building and starting Server..." : "Create & start Server, generate Client code"}
                      </button>
                      {tunnelWizardMessage && <div className="agent-success" role="status">{tunnelWizardMessage}</div>}
                      {tunnelWizardError && <div className="validation-error" role="alert"><XCircle size={16} /><div><strong>Server setup</strong><p>{tunnelWizardError}</p></div></div>}
                    </div>

                    <div className="agent-wizard-card tunnel-wizard-code-card">
                      <div className="agent-list-heading">
                        <div>
                          <h3>2. Copy the Client code</h3>
                          <p>Paste this exact text into the Client panel on the Iran server.</p>
                        </div>
                        {tunnelWizardServerReady && <span className="agent-status approved">START REQUEST OK</span>}
                      </div>
                      <div className="agent-bundle-output">
                        <strong>WWM1 share code</strong>
                        <textarea
                          aria-label="Client WWM1 share code"
                          value={tunnelWizardCode}
                          readOnly
                          placeholder="The share code appears here after Server setup succeeds."
                          spellCheck={false}
                        />
                        <button
                          type="button"
                          className="secondary-button"
                          onClick={copyTunnelWizardCode}
                          disabled={!tunnelWizardCode}
                        >
                          <Copy size={14} /> Copy code
                        </button>
                      </div>
                      <div className="runtime-note">
                        Security: Base64 does not hide this code. Anyone who sees it can read and use the shared tunnel credential. The checksum only detects accidental changes; it does not prove who created the code. Treat it like a password and send it privately to the intended Client operator. The Server's local destination and Server config are not included.
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="tunnel-wizard-layout">
                    <div className="agent-wizard-card">
                      <div className="agent-list-heading">
                        <div>
                          <h3>1. Paste the Server code</h3>
                          <p>Copy the WWM1 text from the foreign panel and paste it here. Newlines are accepted.</p>
                        </div>
                        <span className="agent-status approved">CLIENT</span>
                      </div>
                      <label className="topology-field">
                        Server WWM1 code
                        <textarea
                          aria-label="Paste Client WWM1 code"
                          value={tunnelWizardCode}
                          onChange={(event) => {
                            setTunnelWizardCode(event.target.value);
                            setTunnelWizardImported(false);
                          }}
                          placeholder="WWM1: paste the full code here"
                          spellCheck={false}
                        />
                      </label>
                      <div className="agent-wizard-inline">
                        <label className="topology-field">
                          Local Client listen address
                          <input
                            value={tunnelWizardClientListenAddress}
                            onChange={(event) => setTunnelWizardClientListenAddress(event.target.value)}
                          />
                        </label>
                        <label className="topology-field">
                          Local Client listen port
                          <input
                            type="number"
                            min="1"
                            max="65535"
                            value={tunnelWizardClientListenPort}
                            onChange={(event) => setTunnelWizardClientListenPort(Number(event.target.value))}
                          />
                        </label>
                      </div>
                      <p className="topology-hint">Default 127.0.0.1:1080 keeps the local listener accessible only from this server. Change it only when your client application needs a different bind address or port.</p>
                      <button
                        type="button"
                        className="primary-button"
                        onClick={importTwoPanelClientTunnel}
                        disabled={tunnelWizardBusy || !tunnelWizardCode.trim()}
                      >
                        <FileUp size={15} />
                        {tunnelWizardBusy ? "Checking and starting Client..." : "Import code & start Client"}
                      </button>
                      {tunnelWizardImported && <div className="agent-success" role="status">Client config imported and registered locally.</div>}
                      {tunnelWizardMessage && <div className="agent-success" role="status">{tunnelWizardMessage}</div>}
                      {tunnelWizardError && <div className="validation-error" role="alert"><XCircle size={16} /><div><strong>Client setup</strong><p>{tunnelWizardError}</p></div></div>}
                    </div>
                    <aside className="agent-wizard-card">
                      <h3>What happens on this panel?</h3>
                      <p className="topology-hint">The WWM1 code is decoded and checked. Only the Client graph is imported. This Manager checks its graph and local listener port, registers the Client config and requests a local Core start.</p>
                      <p className="topology-hint">The code does not contain the Server's private local-service destination. No connection is opened between the two Manager panels.</p>
                      <div className="runtime-note">Security: anyone who gets this code can read and use the shared encryption credential. Its checksum does not authenticate the sender. Keep it private and do not post it in public chats, tickets or logs.</div>
                    </aside>
                  </div>
                )}
                  </div>
                </>
              )}

              <details ref={advancedTunnelToolsRef} className="advanced-tunnel-tools">
                <summary>Advanced tools: all graph layouts, multi-tunnel deployment, topology editor and diagnostics</summary>
                <div className="advanced-tunnel-tools-content">
              <div id="advanced-graph-tools">
                <AdvancedGraphEditor apiFetch={panelFetch} />
                <MultiTunnelDeployment apiFetch={panelFetch} />
              </div>
              <div className="topology-builder-block">
                <div className="core-editor-heading">
                  <div>
                    <h2>High-level tunnel topology</h2>
                    <p>Choose the two protocol-role endpoints, the TCP path and the final destination. Country and provider are not part of this model.</p>
                  </div>
                  <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/TOPOLOGY-BUILDER.md" target="_blank" rel="noreferrer">
                    Blueprint API and field guide <ArrowRight size={13} />
                  </a>
                </div>
                <div className="topology-builder-grid">
                  <div className="core-editor-panel">
                    <div className="topology-form-grid">
                      <div className="topology-form-group full">
                        <h3>Template</h3>
                        <label className="topology-field">
                          Tunnel mode
                          <select
                            value={topologyDraft.template}
                            onChange={(event) => setTopologyDraft({ ...topologyDraft, template: event.target.value as TopologyDraft["template"] })}
                          >
                            <option value="tcp-encrypted">TCP + AEAD encryption</option>
                            <option value="tcp-forward">Plain TCP forwarding</option>
                          </select>
                        </label>
                      </div>
                      <div className="topology-form-group">
                        <h3>Client-role endpoint</h3>
                        <label className="topology-field">Endpoint ID
                          <input value={topologyDraft.clientEndpointId} onChange={(event) => setTopologyDraft({ ...topologyDraft, clientEndpointId: event.target.value })} />
                        </label>
                        <label className="topology-field">Display label
                          <input value={topologyDraft.clientEndpointLabel} onChange={(event) => setTopologyDraft({ ...topologyDraft, clientEndpointLabel: event.target.value })} />
                        </label>
                        <label className="topology-field">Local listen address
                          <input value={topologyDraft.clientListenAddress} onChange={(event) => setTopologyDraft({ ...topologyDraft, clientListenAddress: event.target.value })} />
                        </label>
                        <p className="topology-hint">TcpListener bind address. 0.0.0.0 accepts IPv4 on all local interfaces; :: is the IPv6 wildcard.</p>
                        <label className="topology-field">Local listen port
                          <input type="number" min="1" max="65535" value={topologyDraft.clientListenPort} onChange={(event) => setTopologyDraft({ ...topologyDraft, clientListenPort: Number(event.target.value) })} />
                        </label>
                        <label className="topology-field">Remote endpoint address
                          <input value={topologyDraft.remoteAddress} onChange={(event) => setTopologyDraft({ ...topologyDraft, remoteAddress: event.target.value })} />
                        </label>
                        <p className="topology-hint">TcpConnector destination: enter a reachable IP address or hostname for the server-role endpoint, not 0.0.0.0 or ::.</p>
                        <label className="topology-field">Remote endpoint port
                          <input type="number" min="1" max="65535" value={topologyDraft.remotePort} onChange={(event) => setTopologyDraft({ ...topologyDraft, remotePort: Number(event.target.value) })} />
                        </label>
                        <p className="topology-hint">Must match the Listener port on the server-role endpoint.</p>
                      </div>
                      <div className="topology-form-group">
                        <h3>Server-role endpoint</h3>
                        <label className="topology-field">Endpoint ID
                          <input value={topologyDraft.serverEndpointId} onChange={(event) => setTopologyDraft({ ...topologyDraft, serverEndpointId: event.target.value })} />
                        </label>
                        <label className="topology-field">Display label
                          <input value={topologyDraft.serverEndpointLabel} onChange={(event) => setTopologyDraft({ ...topologyDraft, serverEndpointLabel: event.target.value })} />
                        </label>
                        <label className="topology-field">Listener bind address
                          <input value={topologyDraft.serverListenAddress} onChange={(event) => setTopologyDraft({ ...topologyDraft, serverListenAddress: event.target.value })} />
                        </label>
                        <p className="topology-hint">TcpListener bind address. Use 0.0.0.0 to accept IPv4 traffic on all local interfaces.</p>
                        <label className="topology-field">Listener port
                          <input type="number" min="1" max="65535" value={topologyDraft.serverListenPort} onChange={(event) => setTopologyDraft({ ...topologyDraft, serverListenPort: Number(event.target.value) })} />
                        </label>
                        <label className="topology-field">Final destination address
                          <input value={topologyDraft.destinationAddress} onChange={(event) => setTopologyDraft({ ...topologyDraft, destinationAddress: event.target.value })} />
                        </label>
                        <p className="topology-hint">TcpConnector target for the actual service. For a service on this same host, use 127.0.0.1 or its specific local address.</p>
                        <label className="topology-field">Final destination port
                          <input type="number" min="1" max="65535" value={topologyDraft.destinationPort} onChange={(event) => setTopologyDraft({ ...topologyDraft, destinationPort: Number(event.target.value) })} />
                        </label>
                      </div>
                      {topologyDraft.template === "tcp-encrypted" && (
                        <div className="topology-form-group full">
                          <h3>AEAD shared settings</h3>
                          <div className="topology-inline-fields">
                            <label className="topology-field">Shared password (maximum 32 UTF-8 bytes)
                              <input type="password" autoComplete="new-password" value={topologyDraft.password} placeholder="Enter a unique shared secret" onChange={(event) => setTopologyDraft({ ...topologyDraft, password: event.target.value })} />
                            </label>
                            <label className="topology-field">Salt
                              <input value={topologyDraft.salt} onChange={(event) => setTopologyDraft({ ...topologyDraft, salt: event.target.value })} />
                            </label>
                            <label className="topology-field">KDF iterations
                              <input type="number" min="1" max="1000000" value={topologyDraft.kdfIterations} onChange={(event) => setTopologyDraft({ ...topologyDraft, kdfIterations: Number(event.target.value) })} />
                            </label>
                          </div>
                          <p className="topology-hint">The initial blueprint uses chacha20-poly1305 stream mode. Numeric enums, packet mode and other algorithms stay out until installed-binary capability checks exist.</p>
                        </div>
                      )}
                    </div>
                    <div className="core-editor-actions">
                      <button className="primary-button" onClick={buildTopology} disabled={topologyBuilding}>
                        <Cable size={15} /> {topologyBuilding ? "Generating configs..." : "Generate both WaterWall configs"}
                      </button>
                      <button className="secondary-button" onClick={() => {
                        setTopologyDraft(topologyInitial);
                        setTopologyBuildResult(null);
                        setTopologyBuildRequest(null);
                        setConfigRegistrationMessage("");
                        setConfigRegistrationError("");
                        setTopologyBuildError("");
                        setRuntimeValidation(null);
                        setRuntimeValidationError("");
                      }}>
                        Reset blueprint
                      </button>
                    </div>
                  </div>
                  <aside className="validation-panel">
                    <div className="validation-title">Generated topology and compile report</div>
                    {!topologyBuildResult && !topologyBuildError && (
                      <div className="validation-empty">
                        <Network size={22} />
                        <p>The generator builds both node graphs, runs the existing graph and Encryption-pair checks, and prepares downloadable JSON files. No server is contacted.</p>
                      </div>
                    )}
                    {topologyBuildError && (
                      <div className="validation-error">
                        <XCircle size={17} />
                        <div><strong>Could not generate topology</strong><p>{topologyBuildError}</p></div>
                      </div>
                    )}
                    {topologyBuildResult && (
                      <>
                        <div className={`validation-state ${topologyBuildResult.built ? "valid" : "invalid"}`}>
                          {topologyBuildResult.built ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                          <strong>{topologyBuildResult.built ? "Two configs generated" : "Blueprint validation failed"}</strong>
                        </div>
                        <p className="validation-message">{topologyBuildResult.message}</p>
                        {topologyBuildResult.topology && (
                          <>
                            <div className="graph-head-list">
                              <span>Client-role flow</span>
                              <b>{topologyBuildResult.topology.client_flow.join(" → ")}</b>
                            </div>
                            <div className="graph-head-list">
                              <span>Server-role flow</span>
                              <b>{topologyBuildResult.topology.server_flow.join(" → ")}</b>
                            </div>
                          </>
                        )}
                        {topologyBuildResult.artifacts && (
                          <div className="validation-list">
                            <h3><CheckCircle2 size={14} /> Download generated files</h3>
                            {(["client", "server"] as const).map((role) => {
                              const artifact = topologyBuildResult.artifacts![role];
                              return (
                                <div className="validation-item" key={role}>
                                  <code>{artifact.file_name}</code>
                                  <span>{artifact.endpoint_label} · SHA-256 {artifact.sha256.slice(0, 16)}…</span>
                                  <button className="secondary-button" onClick={() => downloadCompiledArtifact(artifact)}>Download JSON</button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                        <div className="runtime-deferred-note"><strong>Runtime Sandbox checks are postponed.</strong><p>Manual runtime acceptance will return after product implementation and the temporary/permanent product test phases. This does not mark untested configurations as production-ready.</p></div>
                        <div className="runtime-validation-actions">
                          <div>
                            <strong>Create and launch a tunnel across two Managers</strong>
                            <p>Prepare, Commit and verify both endpoint configs, activate the server before the client, then check each Manager-owned TCP listener and target. If a stage fails, both exact deployment generations are rolled back; an unreachable peer is shown as requiring rollback retry.</p>
                          </div>
                          <div className="core-editor-actions">
                            <label>
                              This Manager's endpoint role
                              <select
                                value={deploymentLocalRole}
                                onChange={(event) => {
                                  const nextRole = event.target.value as "client" | "server";
                                  setDeploymentLocalRole(nextRole);
                                  const expectedRemoteRole = nextRole === "client" ? "server" : "client";
                                  const match = deploymentProfiles.find((profile) => profile.remote_role === expectedRemoteRole);
                                  setDeploymentRemoteProfileId(match?.profile_id ?? "");
                                  setDeploymentResult(null);
                                  setDeploymentMessage("");
                                  setDeploymentError("");
                                }}
                                disabled={deploymentBusy}
                              >
                                <option value="client">Client endpoint on this Manager</option>
                                <option value="server">Server endpoint on this Manager</option>
                              </select>
                            </label>
                            <label>
                              Paired Manager for the {deploymentLocalRole === "client" ? "server" : "client"} endpoint
                              <select
                                value={deploymentRemoteProfileId}
                                onChange={(event) => setDeploymentRemoteProfileId(event.target.value)}
                                disabled={deploymentBusy || deploymentProfilesLoading}
                              >
                                <option value="">Select a paired Manager</option>
                                {deploymentProfiles
                                  .filter((profile) => profile.remote_role === (deploymentLocalRole === "client" ? "server" : "client"))
                                  .map((profile) => (
                                    <option key={profile.profile_id} value={profile.profile_id}>
                                      {profile.remote_role} · {profile.host}:{profile.port} · {profile.profile_id.slice(0, 8)}
                                    </option>
                                  ))}
                              </select>
                            </label>
                            <label className="runtime-skip-option">
                              <input
                                type="checkbox"
                                checked={skipRuntimeValidationForDeployment}
                                onChange={(event) => setSkipRuntimeValidationForDeployment(event.target.checked)}
                                disabled={deploymentBusy}
                              />
                              <span>
                                <strong>Skip isolated WaterWall startup validation on both Managers</strong>
                                <small>Only the pre-deploy sandbox startup test is skipped. Graph, endpoint-pair, listener-port, deployment verification, live health checks and automatic rollback remain active. Use this only when the isolated runtime test is unavailable.</small>
                              </span>
                            </label>
                            <div>
                              <button
                                type="button"
                                className="secondary-button"
                                onClick={() => void refreshDeploymentProfiles()}
                                disabled={deploymentBusy || deploymentProfilesLoading}
                              >
                                <RefreshCw size={14} /> {deploymentProfilesLoading ? "Loading paired Managers..." : "Refresh paired Managers"}
                              </button>
                              <button
                                type="button"
                                className="primary-button"
                                onClick={() => void createAndLaunchTunnel()}
                                disabled={
                                  !topologyBuildResult.built
                                  || !topologyBuildRequest
                                  || !deploymentRemoteProfileId
                                  || deploymentBusy
                                  || deploymentProfilesLoading
                                }
                              >
                                <Cable size={15} /> {deploymentBusy ? "Deploying and verifying both sides..." : "Create and launch tunnel"}
                              </button>
                            </div>
                          </div>
                        </div>
                        {deploymentProfilesError && (
                          <div className="validation-error">
                            <XCircle size={16} /><div><strong>Paired Manager profiles unavailable</strong><p>{deploymentProfilesError}</p></div>
                          </div>
                        )}
                        {!deploymentProfilesError && !deploymentProfilesLoading
                          && deploymentProfiles.filter((profile) => profile.remote_role === (deploymentLocalRole === "client" ? "server" : "client")).length === 0 && (
                            <div className="runtime-note">
                              No paired Manager profile is configured for the opposite role. Pair and approve the remote Agent, provision its fixed outbound peer profile, and grant this Agent the exact local endpoint role before deploying.
                            </div>
                          )}
                        {deploymentError && (
                          <div className="validation-error" role="alert">
                            <XCircle size={16} />
                            <div>
                              <strong>Two-host deployment did not complete</strong>
                              <p>{deploymentError}</p>
                              {deploymentResult?.failure_phase && <small>Failed during: {deploymentResult.failure_phase}</small>}
                              {deploymentResult?.state === "rollback_required" && (
                                <button
                                  type="button"
                                  className="secondary-button"
                                  onClick={() => void retryDeploymentRollback()}
                                  disabled={deploymentBusy}
                                >
                                  {deploymentBusy ? "Retrying rollback..." : "Retry automatic rollback"}
                                </button>
                              )}
                            </div>
                          </div>
                        )}
                        {deploymentMessage && (
                          <div className="runtime-report-message" role="status">
                            <strong>{deploymentResult?.state === "active" ? "Tunnel is running" : "Deployment recovery confirmed"}</strong>
                            <p>{deploymentMessage}</p>
                          </div>
                        )}
                        {deploymentResult && (
                          <div className="runtime-validation-report">
                            <div className="runtime-probe-report-heading">
                              <div>
                                <strong>Two-host deployment status</strong>
                                <p>Deployment {deploymentResult.deployment_id}</p>
                              </div>
                              <span className={`runtime-state-pill ${deploymentResult.state === "active" ? "ready" : "unknown"}`}>
                                {deploymentResult.state.replaceAll("_", " ")}
                              </span>
                            </div>
                            {deploymentResult.runtime_validation_skipped === true && (
                              <div className="runtime-report-message">
                                <strong>Isolated startup validation was skipped</strong>
                                <p>Isolated WaterWall startup validation was opted out for this deployment. Any endpoint prepared under this policy was staged without running WaterWall in the pre-deploy sandbox. Structural graph and endpoint-pair checks, listener-port checks, hash-bound deployment verification, activation health checks and rollback remain separate controls. This record is not evidence that the full generated graph passed a WaterWall startup test.</p>
                              </div>
                            )}
                            {deploymentResult.peers?.map((peer) => (
                              <div className="runtime-endpoint-result" key={`${peer.peer_type}-${peer.local_role}`}>
                                <div>
                                  <strong>{peer.local_role === "client" ? "Client endpoint" : "Server endpoint"} · {peer.peer_type === "local" ? "This Manager" : "Paired Manager"}</strong>
                                  <span>{peer.state.replaceAll("_", " ")}{peer.error_code ? ` · ${peer.error_code}` : ""}</span>
                                  {peer.health?.manager_owned_listener && (
                                    <small>
                                      Listener: {peer.health.manager_owned_listener.status} · {peer.health.manager_owned_listener.address}:{peer.health.manager_owned_listener.port}
                                    </small>
                                  )}
                                  {peer.health?.tcp_target && (
                                    <small>
                                      TCP target: {peer.health.tcp_target.status} · {peer.health.tcp_target.address}:{peer.health.tcp_target.port}
                                    </small>
                                  )}
                                  {peer.rollback_result?.previous_config_restored && (
                                    <small>Previous Manager-owned config generation restored</small>
                                  )}
                                </div>
                                <div className={`runtime-result-status ${peer.state === "healthy" || peer.state === "rolled_back" ? "passed" : "not-passed"}`}>
                                  {peer.state.replaceAll("_", " ")}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                        <div className="runtime-validation-actions">
                          <div>
                            <strong>Advanced: register one endpoint only</strong>
                            <p>This legacy single-host action stores only the selected local graph and does not launch a paired tunnel. Use the two-Manager deployment action above for coordinated launch.</p>
                          </div>
                          <div className="core-editor-actions">
                            <button
                              className="primary-button"
                              onClick={() => void registerTopologyRole("client")}
                              disabled={!topologyBuildResult.built || !topologyBuildRequest || configRegisteringRole !== ""}
                            >
                              {configRegisteringRole === "client" ? "Registering client..." : "Register client endpoint here"}
                            </button>
                            <button
                              className="secondary-button"
                              onClick={() => void registerTopologyRole("server")}
                              disabled={!topologyBuildResult.built || !topologyBuildRequest || configRegisteringRole !== ""}
                            >
                              {configRegisteringRole === "server" ? "Registering server..." : "Register server endpoint here"}
                            </button>
                          </div>
                        </div>
                        {configRegistrationError && (
                          <div className="validation-error">
                            <XCircle size={16} /><div><strong>Config was not registered</strong><p>{configRegistrationError}</p></div>
                          </div>
                        )}
                        {configRegistrationMessage && (
                          <div className="runtime-report-message" role="status">
                            <strong>Manager-owned config registered</strong>
                            <p>{configRegistrationMessage}</p>
                          </div>
                        )}
                        {topologyBuildResult.errors.length > 0 && (
                          <div className="validation-list">
                            <h3><XCircle size={14} /> Errors ({topologyBuildResult.errors.length})</h3>
                            {topologyBuildResult.errors.map((item, index) => (
                              <div className="validation-item error" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {topologyBuildResult.warnings.length > 0 && (
                          <div className="validation-list">
                            <h3><AlertTriangle size={14} /> Warnings ({topologyBuildResult.warnings.length})</h3>
                            {topologyBuildResult.warnings.map((item, index) => (
                              <div className="validation-item warning" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        <div className="runtime-note">The generated JSON may contain your shared secret. Keep it private and validate each file with its exact installed WaterWall binary before deployment.</div>
                      </>
                    )}
                  </aside>
                </div>
                <p className="core-editor-footnote">The TCP-forward template carries plaintext between endpoints; the AEAD template encrypts that path. The endpoint address used by the client is separate from the server's local bind address. Nothing is committed until you select a paired Manager and explicitly choose Create and launch tunnel.</p>
              </div>

                            <div className="graph-summary">
                <div><strong>{catalogTotal}</strong><span>documented node types</span></div>
                <div><strong>{catalogNodes.filter((node) => node.schema_status === "reference-extracted").length}</strong><span>node schemas available</span></div>
                <div><strong>{graphValidation?.schema_nodes_checked ?? "—"}</strong><span>schemas checked in this graph</span></div>
                <div><strong>{graphValidation?.chain_heads.length ?? "—"}</strong><span>detected chain heads</span></div>
              </div>
              <div className="core-editor-grid">
                <div className="core-editor-panel">
                  <div className="editor-label"><GitBranch size={15} /> config.json <span>WATERWALL NODES[]</span></div>
                  <textarea
                    className="json-editor"
                    aria-label="WaterWall config graph editor"
                    spellCheck={false}
                    value={graphDraft}
                    onChange={(event) => {
                      setGraphDraft(event.target.value);
                      setGraphValidation(null);
                      setGraphValidationError("");
                    }}
                  />
                  <div className="core-editor-actions">
                    <button className="primary-button" onClick={validateConfigDraft} disabled={graphValidating}>
                      <CheckCircle2 size={15} /> {graphValidating ? "Validating..." : "Validate graph"}
                    </button>
                    <button className="secondary-button" onClick={() => {
                      setGraphDraft(configSample);
                      setGraphValidation(null);
                      setGraphValidationError("");
                      setGraphIoMessage("");
                      setGraphIoError("");
                    }}>
                      Reset TCP sample
                    </button>
                    <label className="secondary-button graph-import-control">
                      <FileUp size={14} /> Import config JSON
                      <input
                        className="graph-import-input"
                        type="file"
                        accept=".json,application/json"
                        aria-label="Import config JSON"
                        onChange={(event) => void importGraphFile(event)}
                      />
                    </label>
                    <button className="secondary-button" onClick={exportGraphDraft}>
                      <FileDown size={14} /> Export config JSON
                    </button>
                  </div>
                  {(graphIoMessage || graphIoError) && (
                    <p className={`graph-io-status ${graphIoError ? "error" : "success"}`} role={graphIoError ? "alert" : "status"}>
                      {graphIoError || graphIoMessage}
                    </p>
                  )}
                </div>
                <aside className="validation-panel">
                  <div className="validation-title">Structure validation report</div>
                  {!graphValidation && !graphValidationError && (
                    <div className="validation-empty">
                      <GitBranch size={22} />
                      <p>Checks duplicate names, missing next/Router targets, disconnected middle nodes, chain heads, terminal nodes and cycles.</p>
                    </div>
                  )}
                  {graphValidationError && (
                    <div className="validation-error">
                      <XCircle size={17} />
                      <div><strong>Could not validate</strong><p>{graphValidationError}</p></div>
                    </div>
                  )}
                  {graphValidation && (
                    <>
                      <div className={`validation-state ${graphValidation.valid ? "valid" : "invalid"}`}>
                        {graphValidation.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                        <strong>{graphValidation.valid ? "Graph checks passed" : "Graph errors found"}</strong>
                      </div>
                      <p className="validation-message">{graphValidation.message}</p>
                      <div className="graph-head-list">
                        <span>Chain heads</span>
                        <b>{graphValidation.chain_heads.join(", ") || "Not confirmed"}</b>
                      </div>
                      {graphValidation.connection_checks.length > 0 && (
                        <div className="validation-list graph-connection-list">
                          <h3><Cable size={14} /> Layer compatibility ({graphValidation.connections_checked})</h3>
                          {graphValidation.connection_checks.map((item, index) => {
                            const statusLabel = item.status === "compatible"
                              ? "Compatible"
                              : item.status === "incompatible"
                                ? "Incompatible"
                                : item.status === "ambiguous"
                                  ? "Needs full-chain resolution"
                                  : "Not verified";
                            const connectionLabel = item.kind === "relative-layer-relation" && item.through_node
                              ? `${item.from_node} → ${item.through_node} → ${item.to_node}`
                              : item.kind === "registered-layer-relation"
                                ? `${item.from_node}.${item.left_side ?? "side"} ↔ ${item.to_node}.${item.right_side ?? "side"}`
                                : `${item.from_node} → ${item.to_node}`;
                            return (
                              <div
                                className={`validation-item graph-connection-check ${item.status === "incompatible" ? "error" : item.status === "compatible" ? "compatible" : "warning"}`}
                                key={`${connectionLabel}-${index}`}
                              >
                                <code>{connectionLabel} · {item.from_type} → {item.to_type}</code>
                                <span><strong>{statusLabel}.</strong> {item.message}</span>
                                {item.recommended_bridges.length > 0 && (
                                  <span className="graph-bridge-suggestion">
                                    Recommended intermediary: {item.recommended_bridges.join(" or ")}
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                      {graphValidation.errors.length > 0 && (
                        <div className="validation-list">
                          <h3><XCircle size={14} /> Errors ({graphValidation.errors.length})</h3>
                          {graphValidation.errors.map((item, index) => (
                            <div className="validation-item error" key={`${item.path}-${index}`}>
                              <code>{item.path}</code><span>{item.message}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {graphValidation.warnings.length > 0 && (
                        <div className="validation-list">
                          <h3><AlertTriangle size={14} /> Warnings ({graphValidation.warnings.length})</h3>
                          {graphValidation.warnings.map((item, index) => (
                            <div className="validation-item warning" key={`${item.path}-${index}`}>
                              <code>{item.path}</code><span>{item.message}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {graphValidation.runtime_validation_required && (
                        <div className="runtime-note">This checks the documented graph and available schemas only. It does not execute WaterWall or validate the config with the installed binary.</div>
                      )}
                    </>
                  )}
                </aside>
              </div>
              <div className="pair-validation-block">
                <div className="core-editor-heading">
                  <div>
                    <h2>Generic endpoint pair builder</h2>
                    <p>Choose any two endpoint IDs. Client/server refer only to WaterWall node roles, not country, provider or physical location.</p>
                  </div>
                  <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/PAIR-CONFIG-COMPILER.md" target="_blank" rel="noreferrer">
                    Compiler rules and API <ArrowRight size={13} />
                  </a>
                </div>
                <div className="core-editor-grid">
                  <div className="core-editor-panel">
                    <div className="editor-label"><Network size={15} /> client + server JSON <span>PAIR REQUEST</span></div>
                    <textarea
                      className="json-editor"
                      aria-label="Two-endpoint pair validation request"
                      spellCheck={false}
                      value={pairDraft}
                      onChange={(event) => {
                        setPairDraft(event.target.value);
                        setPairValidation(null);
                        setPairValidationError("");
                        setPairCompileResult(null);
                        setPairCompileError("");
                      }}
                    />
                    <div className="core-editor-actions">
                      <button className="primary-button" onClick={validatePairDraft} disabled={pairValidating}>
                        <ShieldCheck size={15} /> {pairValidating ? "Validating both sides..." : "Validate both endpoints"}
                      </button>
                      <button className="primary-button" onClick={compilePairDraft} disabled={pairCompiling}>
                        <Cable size={15} /> {pairCompiling ? "Compiling..." : "Compile two config files"}
                      </button>
                      <button className="secondary-button" onClick={() => {
                        setPairDraft(pairSample);
                        setPairValidation(null);
                        setPairValidationError("");
                        setPairCompileResult(null);
                        setPairCompileError("");
                      }}>
                        Reset paired sample
                      </button>
                    </div>
                  </div>
                  <aside className="validation-panel">
                    <div className="validation-title">Two-endpoint validation report</div>
                    {!pairValidation && !pairValidationError && (
                      <div className="validation-empty">
                        <Network size={22} />
                        <p>Checks both local graphs, explicit client/server node mappings, Encryption settings and Header wire-mode compatibility.</p>
                      </div>
                    )}
                    {pairValidationError && (
                      <div className="validation-error">
                        <XCircle size={17} />
                        <div><strong>Could not validate</strong><p>{pairValidationError}</p></div>
                      </div>
                    )}
                    {pairCompileError && (
                      <div className="validation-error">
                        <XCircle size={17} />
                        <div><strong>Could not compile</strong><p>{pairCompileError}</p></div>
                      </div>
                    )}
                    {pairCompileResult && (
                      <>
                        <div className={`validation-state ${pairCompileResult.compiled ? "valid" : "invalid"}`}>
                          {pairCompileResult.compiled ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                          <strong>{pairCompileResult.compiled ? "Two config files compiled" : "Compilation stopped"}</strong>
                        </div>
                        <p className="validation-message">{pairCompileResult.message}</p>
                        {pairCompileResult.artifacts && (
                          <div className="validation-list">
                            <h3><CheckCircle2 size={14} /> Generated artifacts</h3>
                            {(["client", "server"] as const).map((role) => {
                              const artifact = pairCompileResult.artifacts![role];
                              return (
                                <div className="validation-item" key={role}>
                                  <code>{artifact.file_name}</code>
                                  <span>{artifact.endpoint_label} · SHA-256 {artifact.sha256.slice(0, 16)}…</span>
                                  <button className="secondary-button" onClick={() => downloadCompiledArtifact(artifact)}>
                                    Download JSON
                                  </button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                        {pairCompileResult.normalizations.length > 0 && (
                          <div className="validation-list">
                            <h3><CheckCircle2 size={14} /> Applied normalizations ({pairCompileResult.normalizations.length})</h3>
                            {pairCompileResult.normalizations.map((item, index) => (
                              <div className="validation-item" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.change}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {pairCompileResult.errors.length > 0 && (
                          <div className="validation-list">
                            <h3><XCircle size={14} /> Errors ({pairCompileResult.errors.length})</h3>
                            {pairCompileResult.errors.map((item, index) => (
                              <div className="validation-item error" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {pairCompileResult.warnings.length > 0 && (
                          <div className="validation-list">
                            <h3><AlertTriangle size={14} /> Warnings ({pairCompileResult.warnings.length})</h3>
                            {pairCompileResult.warnings.map((item, index) => (
                              <div className="validation-item warning" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        <div className="runtime-note">The compiler returns files for any two user-named endpoints. Keep downloaded configs private: they may contain shared secrets. Nothing is written to a host or deployed.</div>
                      </>
                    )}
                    {pairValidation && (
                      <>
                        <div className={`validation-state ${pairValidation.valid ? "valid" : "invalid"}`}>
                          {pairValidation.valid ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
                          <strong>{pairValidation.valid ? "Pair checks passed" : "Pair errors found"}</strong>
                        </div>
                        <p className="validation-message">{pairValidation.message}</p>
                        <div className="graph-head-list">
                          <span>Matched node pairs</span><b>{pairValidation.pair_count}</b>
                        </div>
                        {pairValidation.pair_checks.map((item) => (
                          <div className="validation-item" key={`${item.client_node}-${item.server_node}`}>
                            <code>{item.client_node} ↔ {item.server_node}</code>
                            <span>{item.client_type} / {item.server_type}</span>
                          </div>
                        ))}
                        {pairValidation.errors.length > 0 && (
                          <div className="validation-list">
                            <h3><XCircle size={14} /> Errors ({pairValidation.errors.length})</h3>
                            {pairValidation.errors.map((item, index) => (
                              <div className="validation-item error" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {pairValidation.warnings.length > 0 && (
                          <div className="validation-list">
                            <h3><AlertTriangle size={14} /> Warnings ({pairValidation.warnings.length})</h3>
                            {pairValidation.warnings.map((item, index) => (
                              <div className="validation-item warning" key={`${item.path}-${index}`}>
                                <code>{item.path}</code><span>{item.message}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {pairValidation.runtime_validation_required && (
                          <div className="runtime-note">Both files still need validation with their exact installed WaterWall binaries. This page does not save or deploy either config.</div>
                        )}
                      </>
                    )}
                  </aside>
                </div>
              </div>
              <p className="core-editor-footnote">The builder now includes high-level TCP-forward and TCP+AEAD templates, along with expert JSON editing and pair compilation. Installed-binary validation, visual drag-and-drop, runtime operations and deployment are still future steps.</p>
                </div>
              </details>
            </section>
          )}

          {activePage === "Servers" && <AgentManagement />}

          {activePage === "WaterWall Core" && <CoreRuntimePanel />}

          {activePage === "Monitoring & Logs" && (
            <>
            <section className="monitoring-runtime-view" aria-label="Runtime resource metrics">
              <div className="monitoring-runtime-heading">
                <div>
                  <span className="section-title">RUNTIME RESOURCE SNAPSHOT</span>
                  <h2>Host and WaterWall Core resources</h2>
                  <p>Live host and Manager-owned Core observations. Network interface byte counters are also recorded in a bounded private Manager history; no service or network settings are changed.</p>
                </div>
                <div className="monitoring-runtime-actions">
                  <span>{runtimeMetricsUpdatedAt ? `Updated ${new Date(runtimeMetricsUpdatedAt).toLocaleTimeString()}` : "No snapshot yet"}</span>
                  <button className="secondary-button" onClick={() => void refreshRuntimeMetrics()} disabled={runtimeMetricsLoading}>
                    <RefreshCw size={13} className={runtimeMetricsLoading ? "spin" : ""} />
                    {runtimeMetricsLoading ? "Refreshing…" : "Refresh snapshot"}
                  </button>
                  <button className="secondary-button" onClick={() => void downloadDiagnosticsBundle()} disabled={diagnosticsDownloading}>
                    <FileDown size={13} />
                    {diagnosticsDownloading ? "Preparing bundle…" : "Download diagnostic bundle"}
                  </button>
                </div>
              </div>

              {runtimeMetricsError && <div className="agent-error" role="alert"><AlertTriangle size={14} /><span>{runtimeMetricsError}</span></div>}
              {diagnosticsError && <div className="agent-error" role="alert"><AlertTriangle size={14} /><span>{diagnosticsError}</span></div>}
              {diagnosticsNotice && <p className="monitoring-runtime-note" role="status">{diagnosticsNotice}</p>}
              {runtimeMetricsLoading && !runtimeHostMetrics ? (
                <div className="monitoring-runtime-empty">Reading host and Manager-owned Core metrics…</div>
              ) : !runtimeHostMetrics ? (
                <div className="monitoring-runtime-empty">No runtime snapshot is available yet. Use Refresh snapshot to retry.</div>
              ) : (
                <>
                  <section className="monitoring-resource-section" aria-label="Host resource snapshot">
                    <div className="monitoring-resource-heading">
                      <h3>Manager host</h3>
                      <span className={`monitoring-metric-state ${runtimeHostMetrics.status}`}>{runtimeHostMetrics.status}</span>
                    </div>
                    <div className="monitoring-resource-grid">
                      <article className="monitoring-resource-card">
                        <span>Logical CPUs</span>
                        <strong>{runtimeHostMetrics.host?.cpu_logical_count ?? "—"}</strong>
                        <small>Host-visible processors</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Load average · 1 / 5 / 15 min</span>
                        <strong className="monitoring-resource-value">
                          {runtimeHostMetrics.host?.load_average_1m_5m_15m?.map((value) => value.toFixed(2)).join(" / ") ?? "—"}
                        </strong>
                        <small>Load average is not CPU utilization percent</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Host uptime</span>
                        <strong>{formatUptime(runtimeHostMetrics.host?.uptime_seconds)}</strong>
                        <small>Since the host booted</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Host memory used</span>
                        <strong>{runtimeHostMetrics.host?.memory_used_percent == null ? "—" : `${runtimeHostMetrics.host.memory_used_percent.toFixed(1)}%`}</strong>
                        <small>{formatBytes(runtimeHostMetrics.host?.memory_used_bytes)} / {formatBytes(runtimeHostMetrics.host?.memory_total_bytes)}</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Manager process RSS</span>
                        <strong>{formatBytes(runtimeHostMetrics.manager_process?.vmrss_bytes)}</strong>
                        <small>{runtimeHostMetrics.manager_process?.threads ?? "—"} threads · {runtimeHostMetrics.manager_process?.open_file_descriptors ?? "—"} open files</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Manager cgroup memory</span>
                        <strong>{runtimeHostMetrics.cgroup?.memory_usage_percent == null ? "—" : `${runtimeHostMetrics.cgroup.memory_usage_percent.toFixed(1)}%`}</strong>
                        <small>{formatBytes(runtimeHostMetrics.cgroup?.memory_current_bytes)} / {formatBytes(runtimeHostMetrics.cgroup?.memory_limit_bytes)}</small>
                      </article>
                    </div>
                    {!runtimeHostMetrics.available && <p className="monitoring-runtime-note">{runtimeHostMetrics.reason ?? "Host resource metrics are unavailable."}</p>}
                  </section>

                  <section className="monitoring-resource-section" aria-label="Network interface traffic history">
                    <div className="monitoring-resource-heading">
                      <div>
                        <h3>Network interface traffic</h3>
                        <p>Receive and transmit rates from counters visible in the Manager process's current network namespace.</p>
                      </div>
                      <span className={`monitoring-metric-state ${runtimeNetworkMetrics?.status === "complete" ? "complete" : "partial"}`}>
                        {runtimeNetworkMetrics?.status ?? "unavailable"}
                      </span>
                    </div>
                    {runtimeNetworkMetricsError ? (
                      <p className="monitoring-runtime-note">{runtimeNetworkMetricsError}</p>
                    ) : !runtimeNetworkMetrics ? (
                      <div className="monitoring-runtime-empty">Waiting for the first network counter sample…</div>
                    ) : !runtimeNetworkMetrics.available ? (
                      <div className="monitoring-runtime-empty">Interface counters visible to the Manager are unavailable in this environment.</div>
                    ) : runtimeNetworkMetrics.interfaces.length === 0 ? (
                      <div className="monitoring-runtime-empty">No readable network interface counters were reported.</div>
                    ) : (
                      <>
                        <div className="monitoring-resource-grid">
                          {runtimeNetworkMetrics.interfaces.map((item) => (
                            <article className="monitoring-resource-card" key={item.name}>
                              <span>{item.name}</span>
                              <strong>RX {formatBytesPerSecond(item.rx_bytes_per_second)}</strong>
                              <small>TX {formatBytesPerSecond(item.tx_bytes_per_second)}</small>
                              <small>
                                {item.rate_status === "ready"
                                  ? `Measured over ${runtimeNetworkMetrics.sample_interval_seconds ?? "—"} s`
                                  : `Rate ${item.rate_status.replaceAll("_", " ")} · need a valid consecutive sample`}
                              </small>
                              <div className="monitoring-network-history">
                                <small>Recent persisted rates</small>
                                {getRecentNetworkRates(runtimeNetworkMetrics.history, item.name).length === 0 ? (
                                  <small>More consecutive samples are needed for a trend.</small>
                                ) : getRecentNetworkRates(runtimeNetworkMetrics.history, item.name).map((sample) => (
                                  <small key={sample.sampled_at}>
                                    {new Date(sample.sampled_at * 1000).toLocaleTimeString()} · RX {formatBytesPerSecond(sample.rx_bytes_per_second)} · TX {formatBytesPerSecond(sample.tx_bytes_per_second)}
                                  </small>
                                ))}
                              </div>
                            </article>
                          ))}
                        </div>
                        <div className="monitoring-runtime-service-meta">
                          <span>Stored samples: <b>{runtimeNetworkMetrics.history_count} / {runtimeNetworkMetrics.history_max_samples}</b></span>
                          <span>History response: <b>{runtimeNetworkMetrics.history.length} recent samples</b></span>
                          <span>Latest sample: <b>{new Date(runtimeNetworkMetrics.sampled_at * 1000).toLocaleTimeString()}</b></span>
                          <span>Retention: <b>up to 24 hours, bounded by sample cap</b></span>
                        </div>
                        {runtimeNetworkMetrics.status !== "complete" && (
                          <p className="monitoring-runtime-note">Some interface rows were unavailable or omitted. Rates are not presented as complete host totals.</p>
                        )}
                      </>
                    )}
                    <p className="monitoring-runtime-note">These are counters from the network namespace visible to the Manager, grouped by interface. They include traffic from other programs sharing those interfaces and are not WaterWall Core-specific throughput or a guaranteed view of the physical host. When no previous sample is available, counters reset or sampling gaps exceed five minutes, rates remain unavailable until valid consecutive samples exist. Only interface labels and RX/TX byte counters are persisted; addresses, payloads, socket peers and process identities are not collected.</p>
                  </section>



              <section className="monitoring-resource-section" aria-label="Manager-owned configuration generation history">
                <div className="monitoring-resource-heading">
                  <div>
                    <h3>Configuration generation history</h3>
                    <p>Metadata and tunnel-level differences from hash-verified Manager-owned generations. Configuration contents and secrets are never displayed here.</p>
                  </div>
                  <span className="monitoring-metric-state">{coreTunnelHistory.length} generations</span>
                </div>
                {coreTunnelHistoryError && <p className="monitoring-runtime-note" role="alert">{coreTunnelHistoryError}</p>}
                {coreTunnelHistory.length === 0 ? (
                  <div className="monitoring-runtime-empty">No Manager-owned configuration generations are available for this host.</div>
                ) : (
                  <div className="monitoring-resource-grid">
                    {coreTunnelHistory.map((generation, index) => (
                      <article className="monitoring-resource-card" key={generation.generation_id ?? `empty-${index}`}>
                        <span>{generation.current ? "CURRENT GENERATION" : "PREVIOUS GENERATION"} · {generation.mode}</span>
                        <strong>{generation.tunnel_count} tunnels · {generation.node_count} nodes</strong>
                        <small>{generation.created_at == null ? "Timestamp unavailable" : new Date(generation.created_at * 1000).toLocaleString()}</small>
                        {generation.tunnels.map((tunnel) => (
                          <small key={tunnel.tunnel_id}>
                            {tunnel.name} · {tunnel.role} · {tunnel.node_count} nodes
                          </small>
                        ))}
                        {generation.diff_from_previous && (
                          <small>
                            Since previous: +{generation.diff_from_previous.added_count} added · −{generation.diff_from_previous.removed_count} removed · {generation.diff_from_previous.changed_count} changed
                          </small>
                        )}
                      </article>
                    ))}
                  </div>
                )}
                <p className="monitoring-runtime-note">History is limited to the currently registered generation and up to eight retained prior generations. It is not a continuous file watcher; snapshots exist only at Manager-controlled generation changes.</p>
              </section>

              <section className="monitoring-resource-section" aria-label="Persistent operations history and alerts">
                <div className="monitoring-resource-heading">
                  <div>
                    <h3>Operations history and alerts</h3>
                    <p>Bounded history from samples collected while this page is open; no background monitor is installed.</p>
                  </div>
                  <span className={`monitoring-metric-state ${runtimeOperationsHistory?.status === "available" ? "complete" : "partial"}`}>
                    {runtimeOperationsHistory?.status ?? "unavailable"}
                  </span>
                </div>
                {runtimeOperationsError && <p className="monitoring-runtime-note" role="alert">{runtimeOperationsError}</p>}
                {!runtimeOperationsHistory || runtimeOperationsHistory.items.length === 0 ? (
                  <div className="monitoring-runtime-empty">No operational samples have been recorded yet. Keep Monitoring &amp; Logs open to build a history.</div>
                ) : (
                  <>
                    {runtimeOperationsHistory.alerts.length === 0 ? (
                      <div className="monitoring-runtime-empty"><ShieldCheck size={18} /> No active monitoring alerts.</div>
                    ) : (
                      <div className="monitoring-resource-grid">
                        {runtimeOperationsHistory.alerts.map((alert) => (
                          <article className="monitoring-resource-card" key={alert.code}>
                            <span>{alert.severity.toUpperCase()} · {alert.code.replaceAll("_", " ")}</span>
                            <strong>{alert.message}</strong>
                            <small>First observed {new Date(alert.first_seen * 1000).toLocaleString()}</small>
                            {alert.numeric_value != null && <small>Observed value: {alert.numeric_value.toFixed(1)}%</small>}
                          </article>
                        ))}
                      </div>
                    )}
                    <div className="monitoring-resource-grid">
                      <article className="monitoring-resource-card">
                        <span>Core CPU · derived usage</span>
                        <strong>{runtimeOperationsHistory.items[0].core_cpu_cores_used == null ? "—" : `${runtimeOperationsHistory.items[0].core_cpu_cores_used.toFixed(2)} cores`}</strong>
                        <small>One fully used logical CPU core = 1.0</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Core CPU quota usage</span>
                        <strong>{runtimeOperationsHistory.items[0].core_cpu_quota_percent == null ? "—" : `${runtimeOperationsHistory.items[0].core_cpu_quota_percent.toFixed(1)}%`}</strong>
                        <small>Only shown when a valid cgroup quota exists</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Host uptime at sample</span>
                        <strong>{formatUptime(runtimeOperationsHistory.items[0].host_uptime_seconds)}</strong>
                        <small>{new Date(runtimeOperationsHistory.items[0].sampled_at * 1000).toLocaleTimeString()}</small>
                      </article>
                      <article className="monitoring-resource-card">
                        <span>Core restart counter</span>
                        <strong>{runtimeOperationsHistory.items[0].core_restart_count ?? "—"}</strong>
                        <small>systemd NRestarts for this Manager-owned unit</small>
                      </article>
                    </div>
                    <div className="monitoring-runtime-service-meta">
                      <span>Samples retained: <b>{runtimeOperationsHistory.sample_count} / 8192</b></span>
                      <span>Retention: <b>{runtimeOperationsHistory.retention_days} days</b></span>
                      <span>Recent event records: <b>{runtimeOperationsHistory.events.length}</b></span>
                    </div>
                    <div className="audit-table-wrap">
                      <table className="audit-table">
                        <thead><tr><th>Time</th><th>Core state</th><th>Host memory</th><th>Core CPU</th><th>Restarts</th></tr></thead>
                        <tbody>
                          {runtimeOperationsHistory.items.slice(0, 8).map((item) => (
                            <tr key={item.sampled_at}>
                              <td>{new Date(item.sampled_at * 1000).toLocaleTimeString()}</td>
                              <td>{item.core_active_state ?? "not installed / unavailable"}</td>
                              <td>{item.host_memory_used_percent == null ? "—" : `${item.host_memory_used_percent.toFixed(1)}%`}</td>
                              <td>{item.core_cpu_cores_used == null ? "—" : `${item.core_cpu_cores_used.toFixed(2)} cores`}</td>
                              <td>{item.core_restart_count ?? "—"}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="monitoring-runtime-note">
                      {runtimeOperationsHistory.cpu_metric_note} {runtimeOperationsHistory.sampling_note}
                    </div>
                    {runtimeOperationsHistory.events.length > 0 && (
                      <div className="monitoring-network-history">
                        <strong>Recent operational events</strong>
                        {runtimeOperationsHistory.events.slice(0, 8).map((event) => (
                          <small key={event.event_id}>
                            {new Date(event.occurred_at * 1000).toLocaleTimeString()} · {event.severity} · {event.message}
                          </small>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </section>

                  <section className="monitoring-resource-section" aria-label="Manager-owned WaterWall Core resource snapshot">
                    <div className="monitoring-resource-heading">
                      <div>
                        <h3>Manager-owned WaterWall Core</h3>
                        <p>{monitoredCoreService ? `${monitoredCoreService.unit} · ${monitoredCoreService.active_state ?? "state unavailable"} / ${monitoredCoreService.sub_state ?? "sub-state unavailable"}` : "No verified Manager-owned Core service was discovered."}</p>
                      </div>
                      {monitoredCoreService && <span className={`monitoring-metric-state ${monitoredCoreService.active_state === "active" ? "complete" : "partial"}`}>{monitoredCoreService.active_state ?? "unknown"}</span>}
                    </div>
                    {!monitoredCoreService ? (
                      <div className="monitoring-runtime-empty">Core-specific metrics are shown only for the fixed WaterWall service whose ownership is verified by this Manager. Unmanaged services are intentionally not inspected.</div>
                    ) : (
                      <>
                        <div className="monitoring-resource-grid">
                          <article className="monitoring-resource-card">
                            <span>Core CPU time · cumulative</span>
                            <strong>{formatDurationUsec(runtimeCoreCgroupMetrics?.cpu.usage_usec)}</strong>
                            <small>{runtimeCoreCgroupMetrics?.cpu.quota_cores == null ? (runtimeCoreCgroupMetrics?.cpu.quota_available ? "No explicit cgroup CPU quota" : "Quota unavailable") : `${runtimeCoreCgroupMetrics.cpu.quota_cores.toFixed(2)} CPU cores quota`}</small>
                          </article>
                          <article className="monitoring-resource-card">
                            <span>Core cgroup memory</span>
                            <strong>{runtimeCoreCgroupMetrics?.memory.usage_percent == null ? "—" : `${runtimeCoreCgroupMetrics.memory.usage_percent.toFixed(1)}%`}</strong>
                            <small>{formatBytes(runtimeCoreCgroupMetrics?.memory.current_bytes)} / {formatBytes(runtimeCoreCgroupMetrics?.memory.limit_bytes)}</small>
                          </article>
                          <article className="monitoring-resource-card">
                            <span>Core cgroup processes</span>
                            <strong>{runtimeCoreCgroupMetrics?.processes.current ?? "—"}</strong>
                            <small>{runtimeCoreCgroupMetrics?.processes.limit_unlimited ? "No cgroup task limit" : `Limit ${runtimeCoreCgroupMetrics?.processes.limit ?? "unavailable"}`}</small>
                          </article>
                          <article className="monitoring-resource-card">
                            <span>Core MainPID RSS</span>
                            <strong>{formatBytes(runtimeCoreProcessMetrics?.memory.rss_bytes)}</strong>
                            <small>{runtimeCoreProcessMetrics?.threads.current ?? "—"} threads · verified MainPID only</small>
                          </article>
                          <article className="monitoring-resource-card">
                            <span>Core MainPID CPU time</span>
                            <strong>{runtimeCoreProcessMetrics?.cpu.total_seconds == null ? "—" : `${runtimeCoreProcessMetrics.cpu.total_seconds.toFixed(2)} s`}</strong>
                            <small>Since this process started</small>
                          </article>
                          <article className="monitoring-resource-card">
                            <span>Core MainPID I/O · cumulative</span>
                            <strong>{formatBytes(runtimeCoreProcessMetrics?.io.read_bytes)} read</strong>
                            <small>{formatBytes(runtimeCoreProcessMetrics?.io.write_bytes)} written</small>
                          </article>
                        </div>
                        <div className="monitoring-runtime-service-meta">
                          <span>Restart policy: <b>{monitoredCoreService.restart_policy?.mode ?? "unknown"}</b></span>
                          <span>Last systemd result: <b>{monitoredCoreService.last_exit?.result ?? "not reported"}</b></span>
                          <span>Last exit status: <b>{monitoredCoreService.last_exit?.status ?? "—"}</b></span>
                          <span>Unit file: <b>{monitoredCoreService.unit_file_state ?? "unknown"}</b></span>
                        </div>
                        {(runtimeCoreCgroupMetrics?.status === "unavailable" || runtimeCoreProcessMetrics?.status === "unavailable") && (
                          <p className="monitoring-runtime-note">Some Core counters are unavailable. The dashboard does not request broader permissions or inspect another process to fill missing values.</p>
                        )}
                      </>
                    )}
                  </section>

                  <section className="monitoring-resource-section" aria-label="Observed established TCP connections">
                    <div className="monitoring-resource-heading">
                      <div>
                        <h3>Established TCP connections</h3>
                        <p>Counts matched to configured TCP listener local ports in this network namespace.</p>
                      </div>
                      <span className={`monitoring-metric-state ${monitoredCorePortReport?.status === "complete" ? "complete" : "partial"}`}>
                        {monitoredCorePortReport?.status ?? "unavailable"}
                      </span>
                    </div>
                    {!monitoredCoreUnit ? (
                      <div className="monitoring-runtime-empty">No verified Manager-owned Core service is available for listener observation.</div>
                    ) : monitoredCorePortError ? (
                      <p className="monitoring-runtime-note">{monitoredCorePortError}</p>
                    ) : !monitoredCorePortReport ? (
                      <div className="monitoring-runtime-empty">Listener socket counts are not available yet.</div>
                    ) : monitoredCorePortReport.listeners.filter((item) => item.protocol === "tcp").length === 0 ? (
                      <div className="monitoring-runtime-empty">No configured TCP listener ports were available to compare.</div>
                    ) : (
                      <div className="monitoring-resource-grid">
                        {monitoredCorePortReport.listeners
                          .filter((item) => item.protocol === "tcp")
                          .map((item, index) => (
                            <article className="monitoring-resource-card" key={`${item.node_index ?? "node"}-${item.port_field}-${index}`}>
                              <span>{item.node_type} · {item.configured_port !== null ? `port ${item.configured_port}` : item.configured_range ? `ports ${item.configured_range[0]}–${item.configured_range[1]}` : item.configured_ports ? `ports ${item.configured_ports.join(", ")}` : `${item.configured_port_count} configured ports`}</span>
                              <strong>{item.established_connections?.observed_count ?? "—"}</strong>
                              <small>{item.established_connections?.complete ? "Complete socket-table snapshot" : item.established_connections?.status === "partial" ? "Partial socket-table snapshot" : "Socket-table count unavailable"} · owner not attributed</small>
                            </article>
                          ))}
                      </div>
                    )}
                    <p className="monitoring-runtime-note">These are observed TCP ESTABLISHED rows grouped by local port, not verified per-process or per-service connection totals. Shared network namespaces, other local sockets, and partial procfs reads can affect the count. UDP has no TCP-style established state. This is not an application health check.</p>
                  </section>
                </>
              )}
              <p className="monitoring-runtime-footnote">Snapshots refresh every 15 seconds while this page is open. CPU time and process/cgroup I/O bytes are cumulative counters; network RX/TX rates are calculated from consecutive persisted interface byte counters. Network history is stored privately, capped at 4096 samples and pruned after 24 hours. Rates and established-connection counts describe the Manager-visible network namespace and are not attributed to WaterWall Core. Host memory/load includes other host workloads; Core cgroup metrics cover its service tree, while MainPID metrics cover only the verified systemd main process. No service lifecycle, firewall or network configuration is changed.</p>
            </section>

            <section className="audit-view">
              <div className="audit-view-heading">
                <div>
                  <span className="section-title">SECURITY HISTORY</span>
                  <h2>Administrator audit log</h2>
                  <p>Recent panel login outcomes. Passwords, URL paths, raw IP addresses, Agent tokens and configuration data are never shown here.</p>
                </div>
                <button className="secondary-button" onClick={() => { void refreshAuditEvents(); void refreshRuntimeMetrics(); }} disabled={auditLoading || runtimeMetricsLoading}>
                  <RefreshCw size={13} className={auditLoading || runtimeMetricsLoading ? "spin" : ""} />
                  {auditLoading || runtimeMetricsLoading ? "Refreshing…" : "Refresh"}
                </button>
              </div>

              <div className="audit-summary">
                <div><strong>{auditTotal}</strong><span>Retained events</span></div>
                <div><strong>{auditRetentionDays} days</strong><span>Retention window</span></div>
                <div><strong>5 / 5 min</strong><span>Login failure limit</span></div>
              </div>

              {auditError && <div className="agent-error"><AlertTriangle size={14} /><span>{auditError}</span></div>}

              {auditLoading && auditEvents.length === 0 ? (
                <div className="audit-empty">Loading audit events…</div>
              ) : auditEvents.length === 0 ? (
                <div className="audit-empty">
                  <ShieldCheck size={24} />
                  <strong>No audit events yet</strong>
                  <p>Administrator login outcomes will appear here after the next login attempt.</p>
                </div>
              ) : (
                <div className="audit-table-wrap">
                  <table className="audit-table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Event</th>
                        <th>Result</th>
                        <th>Client reference</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditEvents.map((event) => (
                        <tr key={event.event_id}>
                          <td>{new Date(event.occurred_at * 1000).toLocaleString()}</td>
                          <td><code>{event.event_type}</code></td>
                          <td><span className={`audit-outcome ${event.outcome}`}>{event.outcome}</span></td>
                          <td><code>{event.client_ref}</code></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <p className="audit-footnote">The client reference is a one-way keyed identifier, not an IP address. This view currently records login success, failure and rate-limit events only.</p>
            </section>
            </>
          )}

          {activePage === "Backups" && (
            <section className="backup-view">
              <div className="backup-view-heading">
                <div>
                  <span className="section-title">MANAGER STATE PROTECTION</span>
                  <h2>Manager state backups</h2>
                  <p>Private snapshots of the Manager account, security database and Agent identity state. WaterWall configuration and services are never changed.</p>
                </div>
                <div className="backup-view-actions">
                  <button className="secondary-button" onClick={() => void refreshBackups()} disabled={backupLoading}>
                    <RefreshCw size={13} className={backupLoading ? "spin" : ""} /> Refresh
                  </button>
                  <button className="primary-button" onClick={() => void createManagerBackup()} disabled={backupCreating || backupLoading || backupTotal >= backupMax}>
                    <Database size={14} /> {backupCreating ? "Creating backup…" : "Create backup"}
                  </button>
                </div>
              </div>

              <div className="backup-warning">
                <AlertTriangle size={17} />
                <div>
                  <strong>These archives are not encrypted</strong>
                  <p>Each archive contains the administrator password hash, panel session secret, Agent registry and private key material. Files are stored on this server with mode 0600 in a private directory. Do not copy them to public storage or commit them to source control.</p>
                </div>
              </div>

              {backupError && <div className="agent-error" role="alert"><AlertTriangle size={14} /><span>{backupError}</span></div>}
              {backupNotice && <div className="backup-notice" role="status"><CheckCircle2 size={14} /><span>{backupNotice}</span></div>}

              <div className="backup-summary">
                <div><strong>{backupTotal}</strong><span>Stored archives</span></div>
                <div><strong>{Math.max(0, backupMax - backupTotal)}</strong><span>Available slots</span></div>
                <div><strong>Manager only</strong><span>WaterWall files excluded</span></div>
              </div>

              {backupLoading && backups.length === 0 ? (
                <div className="backup-empty">Loading private backups…</div>
              ) : backups.length === 0 ? (
                <div className="backup-empty">
                  <Database size={24} />
                  <strong>No Manager backups yet</strong>
                  <p>Create a private archive before making changes to Manager identity or security state.</p>
                </div>
              ) : (
                <div className="backup-list">
                  {backups.map((item) => (
                    <article className="backup-item" key={item.id}>
                      <div className="backup-item-details">
                        <strong>{item.id}</strong>
                        <span>{item.modified_at ? `Stored ${new Date(item.modified_at).toLocaleString()}` : "Stored backup archive"}</span>
                        <span>{formatBackupBytes(item.size_bytes)} · {item.status === "verified" ? "Integrity verified" : item.status === "unsafe" ? "Unsafe file metadata" : "Not yet verified"}</span>
                      </div>
                      <div className="backup-item-actions">
                        <button
                          className="secondary-button"
                          onClick={() => void verifyManagerBackup(item.id)}
                          disabled={item.status === "unsafe" || backupVerifyingId !== "" || backupCreating}
                        >
                          <ShieldCheck size={13} /> {backupVerifyingId === item.id ? "Verifying…" : item.status === "verified" ? "Verify again" : "Verify archive"}
                        </button>
                        {item.status === "verified" && (
                          <button
                            className="secondary-button"
                            onClick={() => setRestoreGuideBackup(item)}
                            disabled={backupVerifyingId !== "" || backupCreating}
                          >
                            <ArrowRight size={13} /> Prepare restore instructions
                          </button>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              )}

              {restoreGuideBackup && (
                <section className="backup-restore-guide" aria-label="Restore instructions">
                  <div className="backup-restore-guide-heading">
                    <div>
                      <span className="section-title">OFFLINE MAINTENANCE</span>
                      <h3>Restore guide</h3>
                      <p>Selected archive: <code>{restoreGuideBackup.id}</code></p>
                    </div>
                    <button className="secondary-button" onClick={() => setRestoreGuideBackup(null)}>Close guide</button>
                  </div>
                  <ol className="backup-restore-steps">
                    <li><strong>Use a maintenance window.</strong> The panel does not execute restore commands or stop services. Run the following commands directly on the Manager host as an administrator.</li>
                    <li><strong>Stop the Manager service.</strong> The CLI checks systemd itself and refuses to write unless <code>waterwall-manager.service</code> reports exactly <code>inactive</code>.</li>
                    <li><strong>Copy and verify the selected archive.</strong> The panel-owned archive is copied to a root-owned private directory; the root-only CLI verifies it again before proceeding.</li>
                    <li><strong>Restore with an automatic safety snapshot.</strong> The CLI creates and verifies a fresh snapshot of the current installation, checks that the Manager service is still inactive, and only then starts the staged two-target restore with rollback on a swap failure.</li>
                    <li><strong>Start and review the service.</strong> Start it only after the CLI reports a successful restore. A restored settings file can change the panel URL and invalidate existing sessions, so sign in again using the restored panel path.</li>
                  </ol>
                  <pre className="backup-restore-commands">{[
                    "sudo systemctl stop waterwall-manager.service",
                    `sudo install -d -o root -g root -m 0700 /root/waterwall-manager-restore-${restoreGuideBackup.id}`,
                    `sudo install -o root -g root -m 0600 /var/lib/waterwall-manager-backups/${restoreGuideBackup.id} /root/waterwall-manager-restore-${restoreGuideBackup.id}/selected.tar.gz`,
                    `sudo /opt/waterwall-manager/venv/bin/waterwall-manager-backup verify /root/waterwall-manager-restore-${restoreGuideBackup.id}/selected.tar.gz`,
                    `sudo /opt/waterwall-manager/venv/bin/waterwall-manager-backup restore /root/waterwall-manager-restore-${restoreGuideBackup.id}/selected.tar.gz --confirm-manager-stopped --pre-restore-backup /root/waterwall-manager-restore-${restoreGuideBackup.id}/pre-restore.tar.gz`,
                    "sudo systemctl start waterwall-manager.service",
                    "sudo systemctl status waterwall-manager.service --no-pager",
                  ].join("\n")}</pre>
                  <p className="backup-restore-guide-warning">Do not start the service when the restore command reports an incomplete rollback. Preserve the pre-restore archive and rollback paths for recovery. The panel does not expose a one-click restore endpoint or privileged system operation.</p>
                </section>
              )}

              {backupTotal >= backupMax && <p className="backup-footnote">The panel has reached its fixed archive limit. It does not automatically delete old backups; use the documented root-only CLI workflow to manage retention.</p>}
              <div className="backup-restore-note">
                <strong>Restore stays outside the web service</strong>
                <p>Only integrity-verified backups offer a guided restore checklist. Actual restore remains a root-only CLI operation. The CLI verifies service inactivity and creates a fresh verified pre-restore snapshot; the panel never stops services or replaces Manager state.</p>
              </div>
            </section>
          )}

          {activePage !== "Dashboard" && activePage !== "Servers" && activePage !== "Node Catalog" && activePage !== "Core Settings" && activePage !== "Tunnel Builder" && activePage !== "WaterWall Core" && activePage !== "Monitoring & Logs" && activePage !== "Backups" && (
            <div className="planned-page">
              <div className="planned-page-icon"><Blocks size={25} /></div>
              <h2>{activePage} module</h2>
              <p>This module is in the implementation roadmap. Its controls will be enabled only after the backend, validation rules and safety checks are ready.</p>
              {activePage === "Core Settings" && <a href="https://github.com/hatinati2/WaterWall-Manager/blob/main/docs/CORE-SETTINGS.md" target="_blank" rel="noreferrer">Read the core settings coverage <ArrowRight size={13} /></a>}
            </div>
          )}
        </div>
      </section>
    </main>
  );
}




function formatBackupBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "Unknown size";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(1)} ${units[unitIndex]}`;
}

function createUuidV4(): string {
  const bytes = new Uint8Array(16);
  window.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join("-");
}

function panelBasePath(): string {
  return window.location.pathname.replace(/\/+$/, "");
}

function panelApi(path: string): string {
  return panelBasePath() + path;
}

function panelFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers ?? {});
  const method = (init.method ?? "GET").toUpperCase();
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const csrf = document.cookie
      .split("; ")
      .find((item) => item.startsWith("wwm_csrf="))
      ?.slice("wwm_csrf=".length);
    if (csrf) headers.set("X-CSRF-Token", decodeURIComponent(csrf));
  }
  return fetch(panelApi(path), { ...init, headers, credentials: "same-origin" });
}

function App() {
  const [checking, setChecking] = useState(true);
  const [configured, setConfigured] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    fetch(panelApi("/api/auth/status"), { credentials: "same-origin" })
      .then(async (response) => {
        if (!response.ok) throw new Error("Cannot reach the panel login service.");
        return response.json();
      })
      .then((state: { configured: boolean; authenticated: boolean }) => {
        if (!active) return;
        setConfigured(state.configured);
        setAuthenticated(state.authenticated);
        setChecking(false);
      })
      .catch((error: Error) => {
        if (!active) return;
        setLoginError(error.message);
        setChecking(false);
      });
    return () => { active = false; };
  }, []);

  async function submitLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setLoginError("");
    try {
      const response = await fetch(panelApi("/api/auth/login"), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail ?? "Login failed.");
      setConfigured(true);
      setAuthenticated(true);
      setPassword("");
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : "Login failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function submitLogout() {
    setSubmitting(true);
    setLoginError("");
    try {
      const response = await panelFetch("/api/auth/logout", { method: "POST" });
      if (!response.ok) throw new Error("Sign out failed. Please try again.");
      setAuthenticated(false);
      setUsername("");
      setPassword("");
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : "Sign out failed.");
    } finally {
      setSubmitting(false);
    }
  }

  if (checking) {
    return <main className="auth-screen"><div className="auth-card">Opening WaterWall Manager…</div></main>;
  }

  if (!configured || !authenticated) {
    return (
      <main className="auth-screen">
        <form className="auth-card" onSubmit={submitLogin}>
          <div className="auth-mark"><LockKeyhole size={22} /></div>
          <h1>WaterWall Manager</h1>
          <p>Sign in with the administrator account created during installation.</p>
          {!configured && <div className="auth-error">This panel has not been configured by the installer.</div>}
          <label htmlFor="admin-username">Username</label>
          <input
            id="admin-username"
            autoComplete="username"
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            required
            disabled={!configured || submitting}
          />
          <label htmlFor="admin-password">Password</label>
          <input
            id="admin-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
            disabled={!configured || submitting}
          />
          {loginError && <div className="auth-error">{loginError}</div>}
          <button type="submit" className="primary-button" disabled={!configured || submitting}>
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </main>
    );
  }

  return <DashboardApp onLogout={() => void submitLogout()} loggingOut={submitting} logoutError={loginError} />;
}

export default App;
