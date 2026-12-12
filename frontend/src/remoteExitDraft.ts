export type RemoteExitNode = {
  name: string;
  type: string;
  settings?: Record<string, unknown>;
  next?: string;
};

export type RemoteExitEndpointConfig = {
  name: string;
  "config-version"?: number;
  author?: string;
  "core-minimum-version"?: number;
  nodes: RemoteExitNode[];
};

export type RemoteExitGeneratedConfigs = {
  client: RemoteExitEndpointConfig;
  server: RemoteExitEndpointConfig;
  pairs: Array<{ client_node: string; server_node: string }>;
};

export type SavedRemoteExitDraft = {
  tunnel_id: string;
  name: string;
  local_role: "server";
};

type ApiFetch = (path: string, init?: RequestInit) => Promise<Response>;

export async function saveRemoteExitDraft(
  apiFetch: ApiFetch,
  name: string,
  generated: RemoteExitGeneratedConfigs,
): Promise<SavedRemoteExitDraft> {
  const cleanName = name.trim();
  if (!cleanName || cleanName.length > 80) {
    throw new Error("The saved tunnel name must be 1 to 80 characters.");
  }
  const response = await apiFetch("/api/tunnels", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: cleanName,
      // Guided builders save the full local pair. Only the exact validated
      // Client endpoint is later sent over the existing authenticated mTLS channel.
      local_role: "server",
      design: {
        format: "WWM-ADVANCED-GRAPH",
        version: 1,
        endpoints: {
          client: { id: "client-endpoint", label: "Client" },
          server: { id: "server-endpoint", label: "Server" },
        },
        client_config: generated.client,
        server_config: generated.server,
        pairs: generated.pairs,
      },
    }),
  });
  const payload = await response.json() as {
    tunnel?: SavedRemoteExitDraft;
    detail?: string;
  };
  if (
    !response.ok
    || !payload.tunnel
    || typeof payload.tunnel.tunnel_id !== "string"
    || payload.tunnel.local_role !== "server"
  ) {
    throw new Error(payload.detail ?? "The paired tunnel design could not be saved to the local tunnel library.");
  }
  return payload.tunnel;
}
