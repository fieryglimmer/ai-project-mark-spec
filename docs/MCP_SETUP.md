# 30-Second AI Coding Agent Setup (`c2pa-mcp`)

Connect `c2pa-mcp` (Model Context Protocol JSON-RPC 2.0 stdio server) to **Cursor, Claude Code, Windsurf, or Gemini CLI** so your AI assistant automatically signs commits via out-of-tree `refs/notes/c2pa` without mutating source files or build hashes.

## 1. Install `c2pa-mcp`
Download the pre-compiled binary for Linux, macOS, or Windows from **[GitHub Releases (`v0.3.1`)](https://github.com)** or build from source:
```bash
cargo install --git https://github.com --bin c2pa-mcp
```

## 2. Add to Your AI Coding Assistant (`mcp.json` / `settings.json`)
```json
{
  "mcpServers": {
    "c2pa-project-mark": {
      "command": "c2pa-mcp",
      "args": []
    }
  }
}
```

## 3. What It Protects Automatically
* **Out-of-Tree Provenance (`refs/notes/c2pa`):** Never mutates source files or breaks reproducible build hashes.
* **Anti-Gaming Normalization (`SPEC.md §9`):** Strips comment/whitespace padding and binds `git_tree_sha256` + `policy_lint_passed` to protect developers against token bloat and stealth code sabotage.
* **EU AI Act Article 50(4) Ready:** Emits offline-verifiable human-oversight provenance on every commit.