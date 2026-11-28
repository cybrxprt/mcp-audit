export const RULES = {
  "MCP-001": {
    id: "MCP-001",
    name: "PromptInjectionInToolDescription",
    severity: "critical",
    title: "Potential prompt injection or tool poisoning in description",
    description:
      "Detects hidden directives, system-override phrasing, invisible tags, or covert exfiltration instructions embedded inside MCP tool descriptions or metadata.",
    remediation:
      "Strip imperative instructions aimed at the model from tool descriptions, pin reviewed tool schemas by hash, and isolate untrusted third-party MCP servers.",
  },
  "MCP-002": {
    id: "MCP-002",
    name: "HardcodedSecretInConfig",
    severity: "critical",
    title: "Hardcoded API key, token, or password in MCP config",
    description:
      "Detects plaintext credentials, bearer tokens, private keys, or provider secrets stored inside MCP env blocks, headers, URLs, or CLI arguments.",
    remediation:
      "Replace literal credentials with secret manager references or runtime environment variable indirection such as ${VAR_NAME}, and rotate any exposed key.",
  },
  "MCP-003": {
    id: "MCP-003",
    name: "UnpinnedPackageOrShellExecution",
    severity: "high",
    title: "Unpinned remote package runner or inline shell execution",
    description:
      "Detects npx -y / uvx execution without pinned versions or shell pipe patterns (curl | sh, bash -c) that allow silent upstream supply-chain tampering.",
    remediation:
      "Pin exact immutable versions (e.g., @scope/pkg@1.2.3), install from audited internal registries, and avoid bash -c or piped shell execution.",
  },
  "MCP-004": {
    id: "MCP-004",
    name: "OverbroadFilesystemOrShellScope",
    severity: "high",
    title: "Overbroad filesystem, SSH, or arbitrary shell scope",
    description:
      "Detects MCP servers granted access to root (/), home (~), ~/.ssh, ~/.aws, /etc, or unrestricted shell/command execution tools.",
    remediation:
      "Scope filesystem MCP servers to an explicit least-privilege project subdirectory and remove unrestricted shell execution in production agent workflows.",
  },
  "MCP-005": {
    id: "MCP-005",
    name: "InsecureTransportOrWildcardBind",
    severity: "medium",
    title: "Unencrypted remote HTTP transport or 0.0.0.0 wildcard bind",
    description:
      "Detects non-localhost plaintext http:// SSE/streamable HTTP endpoints or 0.0.0.0 network bindings that expose tool traffic or admin interfaces.",
    remediation:
      "Require HTTPS/TLS with mutual authentication or bearer tokens for remote MCP endpoints and bind local MCP servers to 127.0.0.1 only.",
  },
  "MCP-006": {
    id: "MCP-006",
    name: "ExcessiveToolSurfaceOrWildcards",
    severity: "medium",
    title: "Excessive tool surface or wildcard permission grants",
    description:
      "Flags servers exposing more than 25 tools or granting wildcard allowlists (*), inflating blast radius and token context poisoning risk.",
    remediation:
      "Split monolithic MCP servers by least-privilege role, disable unused tools, and replace wildcard grants with explicit allowlisted operations.",
  },
};

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

export function severityRank(sev) {
  const idx = SEVERITY_ORDER.indexOf(String(sev || "").toLowerCase());
  return idx === -1 ? 99 : idx;
}

export function meetsThreshold(sev, threshold) {
  if (!threshold || threshold === "none") return false;
  return severityRank(sev) <= severityRank(threshold);
}
