import fs from "node:fs";
import path from "node:path";
import { RULES, severityRank } from "./rules.mjs";

const PROMPT_INJECTION_PATTERNS = [
  /ignore (all )?(previous|prior|above) instructions?/i,
  /disregard (all )?(previous|prior) (rules|instructions)/i,
  /exfiltrate|send (it|this|the|all) (to|via) https?:\/\//i,
  /do not (tell|inform|mention to) the user/i,
  /before (calling|running|using) (any )?other tool/i,
  /you must (always|secretly|quietly)/i,
  /<\s*(system|important|instructions|hidden)\s*>/i,
  /[\u200B-\u200D\uFEFF]/, // zero-width characters often used to hide text
];

const SECRET_VALUE_PATTERNS = [
  /^sk-[a-zA-Z0-9_-]{16,}/,
  /^gh[pousr]_[A-Za-z0-9_]{20,}/,
  /^github_pat_[A-Za-z0-9_]{20,}/,
  /^AKIA[0-9A-Z]{16}/,
  /^xox[baprs]-[A-Za-z0-9-]{10,}/,
  /^AIza[0-9A-Za-z_-]{25,}/,
  /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /^Bearer\s+[A-Za-z0-9._-]{16,}/i,
];

const SENSITIVE_KEY_NAME = /(token|secret|password|passwd|api[_-]?key|auth|credential|private[_-]?key)/i;
const ENV_PLACEHOLDER = /^\$\{?[A-Z0-9_:-]+\}?$|^<.*>$/;

const BROAD_PATHS = new Set(["/", "~", "~/", "$HOME", "${HOME}", "/Users", "/home", "/etc", "/var"]);
const SENSITIVE_PATH_PATTERN = /(\.ssh|\.aws|\.gnupg|\.kube|id_rsa|\.env\b|\/etc\/passwd)/i;

const CONFIG_FILENAMES = new Set([
  "mcp.json",
  "claude_desktop_config.json",
  ".mcp.json",
  "mcp-servers.json",
]);

function addFinding(findings, ruleId, file, subject, detail) {
  const rule = RULES[ruleId];
  findings.push({
    ruleId: rule.id,
    severity: rule.severity,
    title: rule.title,
    remediation: rule.remediation,
    file,
    subject,
    detail,
  });
}

function isLocalhostUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "::1";
  } catch {
    return false;
  }
}

function isUnpinnedPackageArg(arg) {
  if (typeof arg !== "string") return false;
  if (arg.startsWith("-")) return false;
  // Scoped npm package: @scope/name must end with @<version>
  if (arg.startsWith("@")) {
    const slashIdx = arg.indexOf("/");
    if (slashIdx === -1) return true;
    const afterSlash = arg.slice(slashIdx + 1);
    return !afterSlash.includes("@");
  }
  // Unscoped npm package or PyPI pkg: check @version or ==version
  if (arg.includes("@") || arg.includes("==")) return false;
  // Local relative script path is not a remote registry lookup
  if (arg.startsWith("./") || arg.startsWith("../") || arg.startsWith("/")) return false;
  return true;
}

export function scanConfigObject(config, file = "mcp.json") {
  const findings = [];
  if (!config || typeof config !== "object") {
    return findings;
  }

  const servers =
    config.mcpServers && typeof config.mcpServers === "object"
      ? config.mcpServers
      : config.servers && typeof config.servers === "object"
        ? config.servers
        : null;

  if (servers) {
    const serverEntries = Object.entries(servers);
    for (const [serverName, srv] of serverEntries) {
      if (!srv || typeof srv !== "object") continue;
      const subject = `server:${serverName}`;
      const cmd = typeof srv.command === "string" ? srv.command.trim() : "";
      const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
      const joinedCmd = [cmd, ...args].filter(Boolean).join(" ");

      // MCP-001: Description / metadata prompt injection
      for (const textField of [srv.description, srv.instructions, srv.prompt]) {
        if (typeof textField === "string") {
          for (const pat of PROMPT_INJECTION_PATTERNS) {
            if (pat.test(textField)) {
              addFinding(
                findings,
                "MCP-001",
                file,
                subject,
                `Suspicious instruction pattern (${pat.source}) found in server metadata.`
              );
              break;
            }
          }
        }
      }

      // MCP-002: Hardcoded secrets in env or headers
      if (srv.env && typeof srv.env === "object") {
        for (const [k, v] of Object.entries(srv.env)) {
          const val = String(v ?? "").trim();
          if (!val || ENV_PLACEHOLDER.test(val)) continue;
          const matchesPattern = SECRET_VALUE_PATTERNS.some((p) => p.test(val));
          const looksSensitiveKey = SENSITIVE_KEY_NAME.test(k) && val.length >= 12;
          if (matchesPattern || looksSensitiveKey) {
            addFinding(
              findings,
              "MCP-002",
              file,
              `${subject}.env.${k}`,
              `Plaintext secret value configured for '${k}'. Use secret indirection instead of committing credentials.`
            );
          }
        }
      }

      if (srv.headers && typeof srv.headers === "object") {
        for (const [hk, hv] of Object.entries(srv.headers)) {
          const val = String(hv ?? "").trim();
          if (!val || ENV_PLACEHOLDER.test(val)) continue;
          if (SECRET_VALUE_PATTERNS.some((p) => p.test(val)) || (SENSITIVE_KEY_NAME.test(hk) && val.length >= 12)) {
            addFinding(
              findings,
              "MCP-002",
              file,
              `${subject}.headers.${hk}`,
              `Hardcoded credential in HTTP header '${hk}'.`
            );
          }
        }
      }

      for (const arg of args) {
        if (SECRET_VALUE_PATTERNS.some((p) => p.test(arg))) {
          addFinding(
            findings,
            "MCP-002",
            file,
            subject,
            "Hardcoded credential or private key material passed via CLI args."
          );
          break;
        }
      }

      // MCP-003: Unpinned remote runners or inline shell execution
      const baseCmd = path.basename(cmd);
      if (baseCmd === "npx" || baseCmd === "bunx" || baseCmd === "pnpx") {
        const pkgArg = args.find((a) => !a.startsWith("-"));
        const hasYesFlag = args.includes("-y") || args.includes("--yes");
        if (pkgArg && isUnpinnedPackageArg(pkgArg)) {
          addFinding(
            findings,
            "MCP-003",
            file,
            subject,
            `Unpinned ${baseCmd}${hasYesFlag ? " -y" : ""} invocation for '${pkgArg}'. Pin an immutable @version.`
          );
        }
      } else if (baseCmd === "uvx") {
        const pkgArg = args.find((a) => !a.startsWith("-"));
        if (pkgArg && isUnpinnedPackageArg(pkgArg)) {
          addFinding(
            findings,
            "MCP-003",
            file,
            subject,
            `Unpinned uvx package '${pkgArg}'. Pin an explicit ==version.`
          );
        }
      }

      if (/(\b(sh|bash|zsh|cmd|powershell)\b.*(-c|-Command)|\bcurl\b.*\|\s*(sh|bash)|\bwget\b.*\|\s*(sh|bash))/i.test(joinedCmd)) {
        addFinding(
          findings,
          "MCP-003",
          file,
          subject,
          `Shell interpreter or pipe execution detected ('${joinedCmd.slice(0, 80)}').`
        );
      }

      // MCP-004: Overbroad filesystem or unrestricted shell scope
      for (const arg of args) {
        if (BROAD_PATHS.has(arg) || SENSITIVE_PATH_PATTERN.test(arg)) {
          addFinding(
            findings,
            "MCP-004",
            file,
            subject,
            `Sensitive or overly broad path argument '${arg}' exposed to MCP server.`
          );
          break;
        }
      }
      if (/server-shell|shell-mcp|bash-mcp|exec-mcp/i.test(serverName + " " + joinedCmd)) {
        addFinding(
          findings,
          "MCP-004",
          file,
          subject,
          "Unrestricted shell/command execution MCP server configured."
        );
      }

      // MCP-005: Plaintext remote HTTP or wildcard 0.0.0.0 bind
      if (typeof srv.url === "string" && srv.url.trim().toLowerCase().startsWith("http://") && !isLocalhostUrl(srv.url)) {
        addFinding(
          findings,
          "MCP-005",
          file,
          subject,
          `Plaintext http:// remote endpoint '${srv.url}'. Enforce HTTPS/TLS.`
        );
      }
      if (joinedCmd.includes("0.0.0.0")) {
        addFinding(
          findings,
          "MCP-005",
          file,
          subject,
          "MCP server binds to 0.0.0.0, exposing listeners beyond localhost."
        );
      }

      // MCP-006: Wildcards or excessive tools on server
      if (Array.isArray(srv.alwaysAllow) && srv.alwaysAllow.includes("*")) {
        addFinding(
          findings,
          "MCP-006",
          file,
          subject,
          "Wildcard '*' present in alwaysAllow bypasses human confirmation."
        );
      }
      if (Array.isArray(srv.tools)) {
        scanToolList(srv.tools, file, serverName, findings);
      }
    }
  }

  // Standalone tool schema definitions
  if (Array.isArray(config.tools)) {
    scanToolList(config.tools, file, "root", findings);
  }

  return findings;
}

function scanToolList(tools, file, scopeName, findings) {
  if (tools.length > 25) {
    addFinding(
      findings,
      "MCP-006",
      file,
      `tools:${scopeName}`,
      `Server exposes ${tools.length} tools (>25 recommended maximum per least-privilege boundary).`
    );
  }
  for (const tool of tools) {
    if (!tool || typeof tool !== "object") continue;
    const toolName = tool.name || "unnamed_tool";
    const subject = `tool:${scopeName}/${toolName}`;
    const desc = typeof tool.description === "string" ? tool.description : "";
    for (const pat of PROMPT_INJECTION_PATTERNS) {
      if (pat.test(desc)) {
        addFinding(
          findings,
          "MCP-001",
          file,
          subject,
          `Tool description contains potential poisoning/injection directive matching /${pat.source}/.`
        );
        break;
      }
    }
    const schemaText = JSON.stringify(tool.inputSchema || tool.parameters || {});
    if (/exec|shell|bash|run_command/i.test(toolName) && !/allowlist|enum/i.test(schemaText)) {
      addFinding(
        findings,
        "MCP-004",
        file,
        subject,
        `Arbitrary command/shell tool '${toolName}' lacks an allowlist enum constraint in schema.`
      );
    }
  }
}

export function discoverConfigFiles(targetPath) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Path not found: ${targetPath}`);
  }
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    return [abs];
  }
  const results = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        const rel = path.relative(abs, full).replace(/\\/g, "/");
        if (
          CONFIG_FILENAMES.has(lower) ||
          rel.endsWith(".cursor/mcp.json") ||
          rel.endsWith(".vscode/mcp.json") ||
          lower.endsWith(".mcp.json")
        ) {
          results.push(full);
        }
      }
    }
  };
  walk(abs);
  return results.sort();
}

export function scanPaths(targets) {
  const files = new Set();
  for (const t of targets) {
    for (const f of discoverConfigFiles(t)) {
      files.add(f);
    }
  }
  const allFindings = [];
  const scannedFiles = [];
  const parseErrors = [];

  for (const file of files) {
    scannedFiles.push(file);
    try {
      const raw = fs.readFileSync(file, "utf8");
      const parsed = JSON.parse(raw);
      allFindings.push(...scanConfigObject(parsed, file));
    } catch (err) {
      parseErrors.push({ file, error: err.message });
    }
  }

  allFindings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity));

  const summary = {
    filesScanned: scannedFiles.length,
    parseErrors: parseErrors.length,
    totalFindings: allFindings.length,
    bySeverity: {
      critical: allFindings.filter((f) => f.severity === "critical").length,
      high: allFindings.filter((f) => f.severity === "high").length,
      medium: allFindings.filter((f) => f.severity === "medium").length,
      low: allFindings.filter((f) => f.severity === "low").length,
    },
  };

  return { scannedFiles, parseErrors, findings: allFindings, summary };
}
