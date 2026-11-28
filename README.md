# mcp-audit by cybrxprt

**Zero-dependency CLI, GitHub Action, and VS Code extension** to audit Model Context Protocol (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) configurations and tool schemas for security risks.

Built by [cybrxprt](https://www.cybrxprt.com/open-source) · Need deeper agentic security? Explore our [AI Red Teaming](https://www.cybrxprt.com/services/ai-red-teaming) and [MCP Security Hardening Guide](https://www.cybrxprt.com/resources/mcp-security-hardening-guide).

---

## Quickstart

Scan your project directory or local Cursor / Claude config with Node 20+:

```bash
npx -y github:cybrxprt/mcp-audit .
# or scan a specific config and emit SARIF for GitHub Code Scanning:
npx -y github:cybrxprt/mcp-audit ~/.cursor/mcp.json --format sarif --out mcp-audit.sarif
```

Local check with git clone:

```bash
git clone https://github.com/cybrxprt/mcp-audit.git
cd mcp-audit
chmod +x bin/mcp-audit.mjs
node bin/mcp-audit.mjs examples/vulnerable-mcp.json
```

---

## Security Rules

| Rule ID | Severity | Check |
| :--- | :--- | :--- |
| `MCP-001` | Critical | Prompt injection, tool poisoning phrases, or hidden zero-width directives in descriptions |
| `MCP-002` | Critical | Hardcoded API keys, private keys, bearer tokens, or credentials in `env`, `headers`, or `args` |
| `MCP-003` | High | Unpinned `npx -y` / `uvx` package execution or inline shell pipe commands (`curl \| sh`, `bash -c`) |
| `MCP-004` | High | Overbroad filesystem access (`/`, `~`, `~/.ssh`, `~/.aws`) or unrestricted shell tools |
| `MCP-005` | Medium | Plaintext non-localhost `http://` remote endpoints or `0.0.0.0` wildcard bindings |
| `MCP-006` | Medium | Wildcard `alwaysAllow: ["*"]` grants or oversized MCP tool surfaces (>25 tools) |

---

## GitHub Action (CI Gate + SARIF)

```yaml
name: MCP Security Audit
on: [pull_request]

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: cybrxprt/mcp-audit@v1.0.0
        with:
          path: "."
          fail-on: "high"
          sarif-file: "mcp-audit.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

---

## VS Code / Cursor Extension (`vscode-extension/`)

The repository includes an unpackaged VS Code extension in [`vscode-extension/`](./vscode-extension) that automatically audits workspace `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, and `claude_desktop_config.json` files on open/save and surfaces inline diagnostics in the **Problems** panel (`cybrxprt: Audit MCP Configurations`).

---

## License

MIT License. See [LICENSE](./LICENSE).
