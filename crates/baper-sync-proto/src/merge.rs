//! Conflict-free structured JSON mergers for Baper's `.baper/state/*` files:
//! `pdf-highlights.json`, `bookmarks.json`, `memory.json`, `flashcards.json`, and `learn.json`.

use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// If `rel_path` is a known Baper JSON state file, merge `local` and `remote`
/// cleanly and return canonical pretty JSON bytes. Returns `None` if not a
/// recognized state file or if either side is not valid JSON.
pub fn merge_baper_state_json(rel_path: &str, local: &[u8], remote: &[u8]) -> Option<Vec<u8>> {
    let norm = rel_path.replace('\\', "/");
    let file_name = norm.rsplit('/').next()?;
    if !norm.starts_with(".baper/") {
        return None;
    }

    let lv: Value = serde_json::from_slice(local).ok()?;
    let rv: Value = serde_json::from_slice(remote).ok()?;

    let merged = match file_name {
        "pdf-highlights.json" => merge_pdf_highlights(lv, rv),
        "bookmarks.json" => merge_bookmarks(lv, rv),
        "flashcards.json" | "memory.json" => merge_spaced_repetition(lv, rv),
        "learn.json" => merge_objects_latest(lv, rv),
        _ => return None,
    };

    serde_json::to_vec_pretty(&merged).ok()
}

fn timestamp_of(v: &Value) -> i64 {
    let Some(obj) = v.as_object() else {
        return 0;
    };
    for key in ["updatedAt", "updated_at", "lastReview", "last_review", "reviewedAt", "createdAt", "created_at", "ts"] {
        if let Some(n) = obj.get(key).and_then(Value::as_i64) {
            return n;
        }
        if let Some(f) = obj.get(key).and_then(Value::as_f64) {
            return f as i64;
        }
    }
    if let Some(reps) = obj.get("reps").and_then(Value::as_i64) {
        return reps;
    }
    0
}

/// Merge `pdf-highlights.json`: top-level `{ files: { <path>: { citekey, highlights: [{ id, ... }] } } }`
/// or flat `{ <path>: { ... } }`.
fn merge_pdf_highlights(local: Value, remote: Value) -> Value {
    match (local, remote) {
        (Value::Object(mut l), Value::Object(r)) => {
            for (k, rv) in r {
                match l.remove(&k) {
                    Some(lv) => {
                        let m = if k == "highlights" {
                            merge_array_by_id(lv, rv)
                        } else if k == "citekey" {
                            let ls = lv.as_str().unwrap_or("").trim();
                            let rs = rv.as_str().unwrap_or("").trim();
                            if !ls.is_empty() {
                                Value::String(ls.to_string())
                            } else {
                                Value::String(rs.to_string())
                            }
                        } else {
                            merge_pdf_highlights(lv, rv)
                        };
                        l.insert(k, m);
                    }
                    None => {
                        l.insert(k, rv);
                    }
                }
            }
            Value::Object(l)
        }
        (lv @ Value::Array(_), rv @ Value::Array(_)) => merge_array_by_id(lv, rv),
        (lv, rv) => {
            if timestamp_of(&rv) > timestamp_of(&lv) {
                rv
            } else {
                lv
            }
        }
    }
}

fn merge_array_by_id(local: Value, remote: Value) -> Value {
    let (Value::Array(la), Value::Array(ra)) = (local, remote) else {
        return Value::Array(Vec::new());
    };
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut fallback = Vec::new();
    for item in la.into_iter().chain(ra) {
        if let Some(id) = item.get("id").and_then(Value::as_str).map(ToString::to_string) {
            match by_id.get(&id) {
                Some(existing) => {
                    let existing_ts = timestamp_of(existing);
                    let incoming_ts = timestamp_of(&item);
                    let mut chosen = if incoming_ts >= existing_ts { item.clone() } else { existing.clone() };
                    // Never lose a user highlight note when the other copy lacks one.
                    let other = if incoming_ts >= existing_ts { existing } else { &item };
                    if let (Some(co), Some(oo)) = (chosen.as_object_mut(), other.as_object()) {
                        let c_empty = co.get("note").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty());
                        if c_empty {
                            if let Some(n) = oo.get("note").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
                                co.insert("note".into(), Value::String(n.to_string()));
                            }
                        }
                    }
                    by_id.insert(id, chosen);
                }
                None => {
                    by_id.insert(id, item);
                }
            }
        } else if !fallback.contains(&item) {
            fallback.push(item);
        }
    }
    let mut out: Vec<Value> = by_id.into_values().collect();
    out.extend(fallback);
    Value::Array(out)
}

/// Merge `bookmarks.json` (array of `{ path, line?, title?, ... }` objects): union by `(path, line)`.
fn merge_bookmarks(local: Value, remote: Value) -> Value {
    let (Value::Array(la), Value::Array(ra)) = (local, remote) else {
        return Value::Array(Vec::new());
    };
    let mut seen: BTreeMap<(String, i64), Value> = BTreeMap::new();
    let mut order = Vec::new();
    for item in la.into_iter().chain(ra) {
        let path = item.get("path").and_then(Value::as_str).unwrap_or("").to_string();
        let line = item.get("line").and_then(Value::as_i64).unwrap_or(-1);
        let key = (path, line);
        if !seen.contains_key(&key) {
            order.push(key.clone());
            seen.insert(key, item);
        } else if let Some(prev) = seen.get(&key) {
            if timestamp_of(&item) > timestamp_of(prev) {
                seen.insert(key, item);
            }
        }
    }
    Value::Array(order.into_iter().filter_map(|k| seen.remove(&k)).collect())
}

/// Merge `flashcards.json` and `memory.json`: object maps keyed by card/item id,
/// keeping whichever copy has the newer review timestamp or higher repetition count.
fn merge_spaced_repetition(local: Value, remote: Value) -> Value {
    merge_objects_latest(local, remote)
}

fn merge_objects_latest(local: Value, remote: Value) -> Value {
    match (local, remote) {
        (Value::Object(mut l), Value::Object(r)) => {
            let mut out = Map::new();
            let mut keys: Vec<String> = l.keys().chain(r.keys()).cloned().collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                match (l.remove(&k), r.get(&k).cloned()) {
                    (Some(lv), Some(rv)) => {
                        let merged = if lv.is_object() && rv.is_object() {
                            let lts = timestamp_of(&lv);
                            let rts = timestamp_of(&rv);
                            if lts > 0 || rts > 0 {
                                if rts > lts {
                                    rv
                                } else {
                                    lv
                                }
                            } else {
                                merge_objects_latest(lv, rv)
                            }
                        } else if lv.is_array() && rv.is_array() {
                            merge_array_by_id(lv, rv)
                        } else if timestamp_of(&rv) > timestamp_of(&lv) {
                            rv
                        } else {
                            lv
                        };
                        out.insert(k, merged);
                    }
                    (Some(lv), None) => {
                        out.insert(k, lv);
                    }
                    (None, Some(rv)) => {
                        out.insert(k, rv);
                    }
                    (None, None) => {}
                }
            }
            Value::Object(out)
        }
        (lv, rv) => {
            if timestamp_of(&rv) > timestamp_of(&lv) {
                rv
            } else {
                lv
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_pdf_highlights_without_losing_notes() {
        let local = br#"{
            "paper.pdf": {
                "citekey": "smith2026",
                "highlights": [
                    { "id": "h1", "page": 2, "text": "Theorem 1", "note": "Important proof", "createdAt": 100 },
                    { "id": "h2", "page": 3, "text": "Lemma 2", "createdAt": 200 }
                ]
            }
        }"#;
        let remote = br#"{
            "paper.pdf": {
                "citekey": "",
                "highlights": [
                    { "id": "h1", "page": 2, "text": "Theorem 1", "createdAt": 150 },
                    { "id": "h3", "page": 5, "text": "Corollary", "createdAt": 300 }
                ]
            }
        }"#;

        let merged_bytes = merge_baper_state_json(".baper/state/pdf-highlights.json", local, remote).unwrap();
        let v: Value = serde_json::from_slice(&merged_bytes).unwrap();
        assert_eq!(v["paper.pdf"]["citekey"], "smith2026");
        let hls = v["paper.pdf"]["highlights"].as_array().unwrap();
        assert_eq!(hls.len(), 3);
        let h1 = hls.iter().find(|h| h["id"] == "h1").unwrap();
        assert_eq!(h1["note"], "Important proof");
    }

    #[test]
    fn merges_bookmarks_and_memory_cards() {
        let b_local = br#"[{"path":"a.md","line":10},{"path":"b.md","line":1}]"#;
        let b_remote = br#"[{"path":"b.md","line":1},{"path":"c.md","line":4}]"#;
        let bm: Value =
            serde_json::from_slice(&merge_baper_state_json(".baper/state/bookmarks.json", b_local, b_remote).unwrap())
                .unwrap();
        assert_eq!(bm.as_array().unwrap().len(), 3);

        let m_local = br#"{"cards":{"c1":{"reps":2,"lastReview":1000},"c2":{"reps":1,"lastReview":500}}}"#;
        let m_remote = br#"{"cards":{"c1":{"reps":3,"lastReview":2000},"c3":{"reps":1,"lastReview":1500}}}"#;
        let mm: Value =
            serde_json::from_slice(&merge_baper_state_json(".baper/state/memory.json", m_local, m_remote).unwrap())
                .unwrap();
        assert_eq!(mm["cards"]["c1"]["reps"], 3);
        assert_eq!(mm["cards"]["c2"]["reps"], 1);
        assert_eq!(mm["cards"]["c3"]["reps"], 1);
    }

    #[test]
    fn ignores_non_state_files() {
        assert!(merge_baper_state_json("notes/doc.md", b"# A", b"# B").is_none());
    }
}
