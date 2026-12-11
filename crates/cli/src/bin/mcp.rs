use c2pa_project_core::c2pa::{C2paManifest, CodeProvenanceAssertion};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::process::Command;

fn handle_mcp_request(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "c2pa-mcp", "version": "0.3.3" }
            }
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "c2pa_mark_commit",
                        "description": "Attach a c2pa.code.provenance manifest to a Git commit via out-of-tree refs/notes/c2pa without mutating source files.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "project_id": { "type": "string" },
                                "commit_sha": { "type": "string" },
                                "human_initiator_did": { "type": "string" },
                                "model_id": { "type": "string" },
                                "model_version": { "type": "string" },
                                "ai_generated_lines": { "type": "integer" },
                                "total_committed_lines": { "type": "integer" }
                            },
                            "required": ["project_id", "human_initiator_did", "model_id", "ai_generated_lines", "total_committed_lines"]
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));

            if tool_name != "c2pa_mark_commit" {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Unknown tool: {tool_name}") }
                }));
            }

            let commit_sha = args
                .get("commit_sha")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    Command::new("git")
                        .args(["rev-parse", "HEAD"])
                        .output()
                        .ok()
                        .and_then(|o| String::from_utf8(o.stdout).ok())
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| "HEAD".into())
                });

            let assertion = CodeProvenanceAssertion {
                project_id: args
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("mcp-project")
                    .into(),
                human_initiator_did: args
                    .get("human_initiator_did")
                    .and_then(|v| v.as_str())
                    .unwrap_or("did:web:creator.example")
                    .into(),
                model_id: args
                    .get("model_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ai-assistant")
                    .into(),
                model_version: args
                    .get("model_version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2026-11")
                    .into(),
                timestamp_utc: chrono::Utc::now().to_rfc3339(),
                commit_sha: commit_sha.clone(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: None,
                generation_seed: None,
                ai_generated_lines: args
                    .get("ai_generated_lines")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as u32,
                total_committed_lines: args
                    .get("total_committed_lines")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as u32,
                compute_cost_micros: 0,
            };

            let manifest = C2paManifest {
                claim_generator: "c2pa-mcp/0.3.3".into(),
                assertion,
                signature: None,
            };
            let manifest_json = serde_json::to_string_pretty(&manifest).unwrap_or_default();

            let _ = Command::new("git")
                .args([
                    "notes",
                    "--ref=c2pa",
                    "add",
                    "-f",
                    "-m",
                    &manifest_json,
                    &commit_sha,
                ])
                .output();

            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": format!("Attached c2pa.code.provenance manifest to refs/notes/c2pa for commit {} (claim_sha256: {})", commit_sha, manifest.claim_sha256_hex())
                    }]
                }
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(req) => {
                if let Some(resp) = handle_mcp_request(&req) {
                    let _ = writeln!(stdout, "{}", resp);
                    let _ = stdout.flush();
                }
            }
            Err(e) => c2pa_project_core::log::log_error(
                "MCP_STDIO",
                "jsonrpc.parse_error",
                &e.to_string(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_initialize_and_tools_list() {
        let init =
            handle_mcp_request(&json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "c2pa-mcp");

        let tools =
            handle_mcp_request(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        assert_eq!(tools["result"]["tools"][0]["name"], "c2pa_mark_commit");
    }
}
