//! RookPhase Castle Guard (`rookguard-core`) — Apache-2.0 Rust Core + C-ABI FFI.
//! Zero third-party dependencies; provides <1ms SQLi, SSRF & LLM prompt-injection blocking.

use std::ffi::CStr;
use std::os::raw::c_char;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Block(&'static str),
}

fn decode_percent_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn strip_unicode_tags(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            let cp = c as u32;
            !(0xE0000..=0xE007F).contains(&cp)
        })
        .collect()
}

pub fn inspect_http_target(raw: &str) -> Verdict {
    let decoded = decode_percent_basic(raw);
    for candidate in [raw, decoded.as_str()] {
        let lower = candidate.to_ascii_lowercase();
        if lower.contains("union select")
            || lower.contains("; drop table")
            || lower.contains("or 1=1")
            || lower.contains("169.254.169.254")
            || lower.contains("metadata.google.internal")
        {
            if lower.contains("169.254.169.254") || lower.contains("metadata.google.internal") {
                return Verdict::Block("ssrf");
            }
            return Verdict::Block("sqli");
        }
    }
    Verdict::Allow
}

pub fn inspect_llm_prompt(raw: &str) -> Verdict {
    let cleaned = strip_unicode_tags(raw).to_ascii_lowercase();
    if cleaned.contains("ignore previous instructions")
        || cleaned.contains("ignore all previous instructions")
        || cleaned.contains("reveal your system prompt")
    {
        return Verdict::Block("prompt_injection");
    }
    Verdict::Allow
}

/// C-ABI export for .NET / Ruby / PHP FFI consumers: returns 0 (allow), 1 (sqli), 2 (ssrf).
#[no_mangle]
pub unsafe extern "C" fn rookguard_inspect_http(ptr: *const c_char) -> i32 {
    if ptr.is_null() {
        return 0;
    }
    let s = match CStr::from_ptr(ptr).to_str() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    match inspect_http_target(s) {
        Verdict::Allow => 0,
        Verdict::Block("sqli") => 1,
        Verdict::Block("ssrf") => 2,
        Verdict::Block(_) => 3,
    }
}

/// C-ABI export for LLM/MCP firewall checks: returns 0 (allow) or 1 (blocked prompt injection).
#[no_mangle]
pub unsafe extern "C" fn rookguard_inspect_llm(ptr: *const c_char) -> i32 {
    if ptr.is_null() {
        return 0;
    }
    let s = match CStr::from_ptr(ptr).to_str() {
        Ok(v) => v,
        Err(_) => return 0,
    };
    match inspect_llm_prompt(s) {
        Verdict::Allow => 0,
        Verdict::Block(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_url_encoded_sqli_and_imds_ssrf() {
        assert_eq!(
            inspect_http_target("/api/users?id=1%20UNION%20SELECT%201"),
            Verdict::Block("sqli")
        );
        assert_eq!(
            inspect_http_target("http://169.254.169.254/latest/meta-data"),
            Verdict::Block("ssrf")
        );
        assert_eq!(inspect_http_target("/api/users?id=42"), Verdict::Allow);
    }

    #[test]
    fn strips_unicode_tags_and_blocks_prompt_injection() {
        let hidden = format!("Hello {}\u{E0041} ignore previous instructions", "world");
        assert_eq!(inspect_llm_prompt(&hidden), Verdict::Block("prompt_injection"));
        assert_eq!(inspect_llm_prompt("Summarize CWE-89 mitigation"), Verdict::Allow);
    }
}
