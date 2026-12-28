//! Zero-dependency Rust core for route canonicalization, SplitMix64 fingerprinting, and set-diff drift scoring.

use std::collections::BTreeSet;

/// Result of comparing normalized code routes against normalized specification routes.
#[derive(Debug, Clone, PartialEq)]
pub struct DriftDiff {
    pub undocumented: Vec<String>,
    pub ghost_spec: Vec<String>,
    pub drift_score: f64,
}

/// Normalize an HTTP route path and unify `{id}`, `:id`, and `<type:id>` into `{}`.
pub fn normalize_route_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let no_trail = trimmed.trim_end_matches('/');
    let parts: Vec<&str> = no_trail.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        if (seg.starts_with('{') && seg.ends_with('}'))
            || (seg.starts_with('<') && seg.ends_with('>'))
            || (seg.starts_with(':') && seg.len() > 1)
        {
            out.push_str("{}");
        } else {
            out.push_str(seg);
        }
    }
    out
}

/// Deterministic 64-bit SplitMix64 mixing function over arbitrary spec text.
pub fn splitmix64_fingerprint(input: &str) -> u64 {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for &b in input.as_bytes() {
        state = state.wrapping_add(b as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        state = z ^ (z >> 31);
    }
    state
}

/// Compute set-diff drift between code routes and specification routes.
pub fn compute_route_drift(code_routes: &[&str], spec_routes: &[&str]) -> DriftDiff {
    let code_set: BTreeSet<String> = code_routes.iter().map(|r| normalize_route_path(r)).collect();
    let spec_set: BTreeSet<String> = spec_routes.iter().map(|r| normalize_route_path(r)).collect();

    let undocumented: Vec<String> = code_set.difference(&spec_set).cloned().collect();
    let ghost_spec: Vec<String> = spec_set.difference(&code_set).cloned().collect();
    let raw_score = ((undocumented.len() + ghost_spec.len()) as f64) * 18.0;
    let drift_score = if raw_score > 100.0 { 100.0 } else { raw_score };

    DriftDiff {
        undocumented,
        ghost_spec,
        drift_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_route_path_unifies_parameters() {
        assert_eq!(normalize_route_path("/items/{item_id}/"), "/items/{}");
        assert_eq!(normalize_route_path("/items/:id"), "/items/{}");
        assert_eq!(normalize_route_path("/items/<int:id>"), "/items/{}");
        assert_eq!(normalize_route_path("/"), "/");
    }

    #[test]
    fn test_splitmix64_fingerprint_is_deterministic() {
        let h1 = splitmix64_fingerprint("GET /v1/items/{}");
        let h2 = splitmix64_fingerprint("GET /v1/items/{}");
        let h3 = splitmix64_fingerprint("POST /v1/items/{}");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn test_compute_route_drift_detects_missing_and_ghost() {
        let diff = compute_route_drift(
            &["/health", "/v1/items/{item_id}"],
            &["/v1/items/:id", "/legacy/v0"],
        );
        assert_eq!(diff.undocumented, vec!["/health".to_string()]);
        assert_eq!(diff.ghost_spec, vec!["/legacy/v0".to_string()]);
        assert!((diff.drift_score - 36.0).abs() < f64::EPSILON);
    }
}
