use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct StructuredEvent {
    pub epoch_secs: u64,
    pub level: String,
    pub stage: String,
    pub c2pa_code: String,
    pub message: String,
}

pub fn emit_event(level: &str, stage: &str, c2pa_code: &str, message: &str) {
    if std::env::var("SUITEMARK_LOG")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
    {
        let epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ev = StructuredEvent {
            epoch_secs,
            level: level.into(),
            stage: stage.into(),
            c2pa_code: c2pa_code.into(),
            message: message.into(),
        };
        if let Ok(line) = serde_json::to_string(&ev) {
            eprintln!("{line}");
        }
    }
}

pub fn log_error(stage: &str, c2pa_code: &str, message: &str) {
    emit_event("ERROR", stage, c2pa_code, message);
}
pub fn log_info(stage: &str, c2pa_code: &str, message: &str) {
    emit_event("INFO", stage, c2pa_code, message);
}
