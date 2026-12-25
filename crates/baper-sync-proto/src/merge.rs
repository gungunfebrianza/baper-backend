//! Conflict-free structured JSON mergers for Baper's `.baper/state/*` files
//! (with tombstone/deletion awareness), 3-way Markdown/line merging, and RFC 6902
//! JSON Patch application for delta commits.

use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// If `rel_path` is a known Baper JSON state file, merge `local` and `remote`
/// cleanly (honouring tombstones `deleted: true` / `deletedAt` so deleted items
/// never resurrect as zombies) and return canonical pretty JSON bytes.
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
    let mut best = 0i64;
    for key in [
        "deletedAt",
        "deleted_at",
        "updatedAt",
        "updated_at",
        "lastReview",
        "last_review",
        "reviewedAt",
        "createdAt",
        "created_at",
        "ts",
    ] {
        if let Some(n) = obj.get(key).and_then(Value::as_i64) {
            best = best.max(n);
        } else if let Some(f) = obj.get(key).and_then(Value::as_f64) {
            best = best.max(f as i64);
        }
    }
    if best > 0 {
        return best;
    }
    if let Some(reps) = obj.get("reps").and_then(Value::as_i64) {
        return reps;
    }
    0
}

fn is_tombstone(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("deleted").and_then(Value::as_bool).unwrap_or(false)
        || obj.get("deletedAt").and_then(Value::as_i64).is_some_and(|t| t > 0)
        || obj.get("deleted_at").and_then(Value::as_i64).is_some_and(|t| t > 0)
}

/// Compare two versions of the same object under LWW-Element-Set semantics:
/// higher timestamp wins; on ties, a tombstone wins so deletions do not silently resurrect.
fn pick_lww<'a>(existing: &'a Value, incoming: &'a Value) -> (&'a Value, &'a Value) {
    let e_ts = timestamp_of(existing);
    let i_ts = timestamp_of(incoming);
    if i_ts > e_ts {
        (incoming, existing)
    } else if e_ts > i_ts {
        (existing, incoming)
    } else if is_tombstone(incoming) && !is_tombstone(existing) {
        (incoming, existing)
    } else if is_tombstone(existing) && !is_tombstone(incoming) {
        (existing, incoming)
    } else {
        (incoming, existing)
    }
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
        (lv, rv) => pick_lww(&lv, &rv).0.clone(),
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
                    let (winner, loser) = pick_lww(existing, &item);
                    let mut chosen = winner.clone();
                    // Never lose a user highlight note when the winner is still live.
                    if !is_tombstone(&chosen) {
                        if let (Some(co), Some(oo)) = (chosen.as_object_mut(), loser.as_object()) {
                            let c_empty = co.get("note").and_then(Value::as_str).is_none_or(|s| s.trim().is_empty());
                            if c_empty {
                                if let Some(n) =
                                    oo.get("note").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
                                {
                                    co.insert("note".into(), Value::String(n.to_string()));
                                }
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

/// Merge `bookmarks.json` (array of `{ path, line?, title?, deleted?, deletedAt? }` objects):
/// LWW-Element-Set union by `(path, line)`.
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
        if let Some(prev) = seen.get(&key) {
            let (winner, _) = pick_lww(prev, &item);
            seen.insert(key, winner.clone());
        } else {
            order.push(key.clone());
            seen.insert(key, item);
        }
    }
    Value::Array(order.into_iter().filter_map(|k| seen.remove(&k)).collect())
}

/// Merge `flashcards.json` and `memory.json`: object maps keyed by card/item id,
/// keeping whichever copy has the newer timestamp/tombstone or higher repetition count.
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
                            if lts > 0 || rts > 0 || is_tombstone(&lv) || is_tombstone(&rv) {
                                pick_lww(&lv, &rv).0.clone()
                            } else {
                                merge_objects_latest(lv, rv)
                            }
                        } else if lv.is_array() && rv.is_array() {
                            merge_array_by_id(lv, rv)
                        } else {
                            pick_lww(&lv, &rv).0.clone()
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
        (lv, rv) => pick_lww(&lv, &rv).0.clone(),
    }
}

// ---------------------------------------------------------------------------
// 3-Way Line Merge (Markdown & Plaintext Notes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    Clean(String),
    Conflict { merged: String, conflicts: usize },
}

/// Compute LCS matching index pairs between `a` and `b`.
fn lcs_anchors(a: &[&str], b: &[&str]) -> Vec<(usize, usize)> {
    let (m, n) = (a.len(), b.len());
    // Guard memory for huge files; fall back to prefix/suffix anchoring.
    if m.saturating_mul(n) > 4_000_000 {
        let mut anchors = Vec::new();
        let prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
        for i in 0..prefix {
            anchors.push((i, i));
        }
        let suffix = a[prefix..].iter().rev().zip(b[prefix..].iter().rev()).take_while(|(x, y)| x == y).count();
        for k in (0..suffix).rev() {
            anchors.push((m - 1 - k, n - 1 - k));
        }
        return anchors;
    }
    let mut dp = vec![0u32; (m + 1) * (n + 1)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * (n + 1) + j] = if a[i] == b[j] {
                dp[(i + 1) * (n + 1) + (j + 1)] + 1
            } else {
                dp[(i + 1) * (n + 1) + j].max(dp[i * (n + 1) + (j + 1)])
            };
        }
    }
    let mut anchors = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if a[i] == b[j] {
            anchors.push((i, j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    anchors
}

/// 3-way line-level merge for Markdown notes using common ancestor `base`.
/// Non-overlapping edits on different sections/lines auto-merge cleanly; overlapping
/// edits produce standard conflict markers with the conflict count.
pub fn merge_text_three_way(base: &str, local: &str, remote: &str) -> MergeOutcome {
    if local == remote {
        return MergeOutcome::Clean(local.to_string());
    }
    if local == base {
        return MergeOutcome::Clean(remote.to_string());
    }
    if remote == base {
        return MergeOutcome::Clean(local.to_string());
    }

    let b_lines: Vec<&str> = base.lines().collect();
    let l_lines: Vec<&str> = local.lines().collect();
    let r_lines: Vec<&str> = remote.lines().collect();

    let l_map: BTreeMap<usize, usize> = lcs_anchors(&b_lines, &l_lines).into_iter().collect();
    let r_map: BTreeMap<usize, usize> = lcs_anchors(&b_lines, &r_lines).into_iter().collect();

    // Common base lines untouched by BOTH sides form synchronization points.
    let mut sync_points: Vec<(usize, usize, usize)> = Vec::new();
    for bi in 0..b_lines.len() {
        if let (Some(&li), Some(&ri)) = (l_map.get(&bi), r_map.get(&bi)) {
            sync_points.push((bi, li, ri));
        }
    }
    sync_points.push((b_lines.len(), l_lines.len(), r_lines.len()));

    let mut out: Vec<String> = Vec::new();
    let mut conflicts = 0usize;
    let (mut pb, mut pl, mut pr) = (0usize, 0usize, 0usize);

    for (bi, li, ri) in sync_points {
        let b_seg = &b_lines[pb..bi];
        let l_seg = &l_lines[pl..li];
        let r_seg = &r_lines[pr..ri];

        if l_seg == r_seg {
            out.extend(l_seg.iter().map(|s| (*s).to_string()));
        } else if l_seg == b_seg {
            out.extend(r_seg.iter().map(|s| (*s).to_string()));
        } else if r_seg == b_seg {
            out.extend(l_seg.iter().map(|s| (*s).to_string()));
        } else {
            conflicts += 1;
            out.push("<<<<<<< LOCAL".into());
            out.extend(l_seg.iter().map(|s| (*s).to_string()));
            out.push("=======".into());
            out.extend(r_seg.iter().map(|s| (*s).to_string()));
            out.push(">>>>>>> REMOTE".into());
        }

        if bi < b_lines.len() {
            out.push(b_lines[bi].to_string());
            pb = bi + 1;
            pl = li + 1;
            pr = ri + 1;
        }
    }

    let trailing_nl = local.ends_with('\n') || remote.ends_with('\n');
    let mut joined = out.join("\n");
    if trailing_nl && !joined.is_empty() {
        joined.push('\n');
    }
    if conflicts == 0 {
        MergeOutcome::Clean(joined)
    } else {
        MergeOutcome::Conflict { merged: joined, conflicts }
    }
}

// ---------------------------------------------------------------------------
// RFC 6902 JSON Patch Applier (for `CommitOp::Patch` with `json_patch`)
// ---------------------------------------------------------------------------

fn unescape_pointer_token(t: &str) -> String {
    t.replace("~1", "/").replace("~0", "~")
}

fn split_pointer(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(format!("invalid JSON pointer: {path}"));
    };
    Ok(rest.split('/').map(unescape_pointer_token).collect())
}

fn resolve_parent_mut<'a>(doc: &'a mut Value, tokens: &[String]) -> Result<&'a mut Value, String> {
    let mut cur = doc;
    for tok in tokens {
        cur = match cur {
            Value::Object(m) => m.get_mut(tok).ok_or_else(|| format!("missing object key '{tok}'"))?,
            Value::Array(a) => {
                let idx: usize = tok.parse().map_err(|_| format!("invalid array index '{tok}'"))?;
                a.get_mut(idx).ok_or_else(|| format!("array index {idx} out of bounds"))?
            }
            _ => return Err(format!("cannot traverse primitive at '{tok}'")),
        };
    }
    Ok(cur)
}

fn resolve_ref<'a>(doc: &'a Value, tokens: &[String]) -> Result<&'a Value, String> {
    let mut cur = doc;
    for tok in tokens {
        cur = match cur {
            Value::Object(m) => m.get(tok).ok_or_else(|| format!("missing object key '{tok}'"))?,
            Value::Array(a) => {
                let idx: usize = tok.parse().map_err(|_| format!("invalid array index '{tok}'"))?;
                a.get(idx).ok_or_else(|| format!("array index {idx} out of bounds"))?
            }
            _ => return Err(format!("cannot traverse primitive at '{tok}'")),
        };
    }
    Ok(cur)
}

fn json_add(doc: &mut Value, path: &str, value: Value) -> Result<(), String> {
    let tokens = split_pointer(path)?;
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (last, parent_tokens) = tokens.split_last().unwrap();
    match resolve_parent_mut(doc, parent_tokens)? {
        Value::Object(m) => {
            m.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(a) => {
            if last == "-" {
                a.push(value);
            } else {
                let idx: usize = last.parse().map_err(|_| format!("invalid array index '{last}'"))?;
                if idx > a.len() {
                    return Err(format!("array index {idx} out of bounds"));
                }
                a.insert(idx, value);
            }
            Ok(())
        }
        _ => Err(format!("target parent for '{path}' is not a container")),
    }
}

fn json_remove(doc: &mut Value, path: &str) -> Result<Value, String> {
    let tokens = split_pointer(path)?;
    if tokens.is_empty() {
        return Err("cannot remove document root".into());
    }
    let (last, parent_tokens) = tokens.split_last().unwrap();
    match resolve_parent_mut(doc, parent_tokens)? {
        Value::Object(m) => m.remove(last).ok_or_else(|| format!("missing key '{last}'")),
        Value::Array(a) => {
            let idx: usize = last.parse().map_err(|_| format!("invalid array index '{last}'"))?;
            if idx >= a.len() {
                return Err(format!("array index {idx} out of bounds"));
            }
            Ok(a.remove(idx))
        }
        _ => Err(format!("target parent for '{path}' is not a container")),
    }
}

/// Apply an RFC 6902 JSON Patch (`[{"op": "add"|"remove"|"replace"|"move"|"copy"|"test", ...}]`)
/// to `doc`. Returns an error string if any operation or `test` fails.
pub fn apply_json_patch(doc: &mut Value, patch: &[Value]) -> Result<(), String> {
    for (i, entry) in patch.iter().enumerate() {
        let obj = entry.as_object().ok_or_else(|| format!("patch op {i} is not an object"))?;
        let op = obj.get("op").and_then(Value::as_str).ok_or_else(|| format!("patch op {i} missing 'op'"))?;
        let path = obj.get("path").and_then(Value::as_str).ok_or_else(|| format!("patch op {i} missing 'path'"))?;
        match op {
            "add" => {
                let val = obj.get("value").cloned().ok_or_else(|| format!("patch op {i} missing 'value'"))?;
                json_add(doc, path, val)?;
            }
            "remove" => {
                json_remove(doc, path)?;
            }
            "replace" => {
                let val = obj.get("value").cloned().ok_or_else(|| format!("patch op {i} missing 'value'"))?;
                let tokens = split_pointer(path)?;
                if tokens.is_empty() {
                    *doc = val;
                } else {
                    let (last, parent_tokens) = tokens.split_last().unwrap();
                    match resolve_parent_mut(doc, parent_tokens)? {
                        Value::Object(m) => {
                            if !m.contains_key(last) {
                                return Err(format!("replace target '{path}' does not exist"));
                            }
                            m.insert(last.clone(), val);
                        }
                        Value::Array(a) => {
                            let idx: usize = last.parse().map_err(|_| format!("invalid array index '{last}'"))?;
                            if idx >= a.len() {
                                return Err(format!("array index {idx} out of bounds"));
                            }
                            a[idx] = val;
                        }
                        _ => return Err(format!("replace parent for '{path}' is not a container")),
                    }
                }
            }
            "move" => {
                let from =
                    obj.get("from").and_then(Value::as_str).ok_or_else(|| format!("patch op {i} missing 'from'"))?;
                let moved = json_remove(doc, from)?;
                json_add(doc, path, moved)?;
            }
            "copy" => {
                let from =
                    obj.get("from").and_then(Value::as_str).ok_or_else(|| format!("patch op {i} missing 'from'"))?;
                let tokens = split_pointer(from)?;
                let copied = resolve_ref(doc, &tokens)?.clone();
                json_add(doc, path, copied)?;
            }
            "test" => {
                let expected = obj.get("value").ok_or_else(|| format!("patch op {i} missing 'value'"))?;
                let tokens = split_pointer(path)?;
                let actual = resolve_ref(doc, &tokens)?;
                if actual != expected {
                    return Err(format!("test op {i} at '{path}' failed"));
                }
            }
            other => return Err(format!("unsupported JSON patch op '{other}'")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_pdf_highlights_without_losing_notes_and_honours_tombstones() {
        let local = br#"{
            "paper.pdf": {
                "citekey": "smith2026",
                "highlights": [
                    { "id": "h1", "page": 2, "text": "Theorem 1", "note": "Important proof", "createdAt": 100 },
                    { "id": "h2", "page": 3, "text": "Lemma 2", "createdAt": 200, "deleted": true, "deletedAt": 400 }
                ]
            }
        }"#;
        let remote = br#"{
            "paper.pdf": {
                "citekey": "",
                "highlights": [
                    { "id": "h1", "page": 2, "text": "Theorem 1", "createdAt": 150 },
                    { "id": "h2", "page": 3, "text": "Lemma 2", "createdAt": 200 },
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
        // Tombstone at ts=400 wins over live entry at ts=200 (no zombie resurrection).
        let h2 = hls.iter().find(|h| h["id"] == "h2").unwrap();
        assert_eq!(h2["deleted"], true);
    }

    #[test]
    fn merges_bookmarks_and_memory_cards() {
        let b_local = br#"[{"path":"a.md","line":10},{"path":"b.md","line":1,"deleted":true,"deletedAt":900}]"#;
        let b_remote = br#"[{"path":"b.md","line":1,"createdAt":100},{"path":"c.md","line":4}]"#;
        let bm: Value =
            serde_json::from_slice(&merge_baper_state_json(".baper/state/bookmarks.json", b_local, b_remote).unwrap())
                .unwrap();
        assert_eq!(bm.as_array().unwrap().len(), 3);
        assert_eq!(bm.as_array().unwrap()[1]["deleted"], true);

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
    fn three_way_markdown_merge_handles_clean_and_conflicting_edits() {
        let base = "# Title\n\nIntro\n\n## Section A\nOld A\n\n## Section B\nOld B\n";
        let local = "# Title\n\nIntro\n\n## Section A\nNew A from Mac\n\n## Section B\nOld B\n";
        let remote = "# Title\n\nIntro\n\n## Section A\nOld A\n\n## Section B\nNew B from Linux\n";
        assert_eq!(
            merge_text_three_way(base, local, remote),
            MergeOutcome::Clean("# Title\n\nIntro\n\n## Section A\nNew A from Mac\n\n## Section B\nNew B from Linux\n".into())
        );

        let local2 = "# Title\nLocal line\n";
        let remote2 = "# Title\nRemote line\n";
        match merge_text_three_way("# Title\nOrig\n", local2, remote2) {
            MergeOutcome::Conflict { merged, conflicts } => {
                assert_eq!(conflicts, 1);
                assert!(merged.contains("<<<<<<< LOCAL") && merged.contains(">>>>>>> REMOTE"));
            }
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    #[test]
    fn json_patch_applies_rfc6902_ops() {
        let mut doc = serde_json::json!({"a": 1, "items": ["x"]});
        let patch = serde_json::json!([
            {"op": "test", "path": "/a", "value": 1},
            {"op": "replace", "path": "/a", "value": 2},
            {"op": "add", "path": "/items/-", "value": "y"},
            {"op": "add", "path": "/meta", "value": {"ok": true}}
        ]);
        apply_json_patch(&mut doc, patch.as_array().unwrap()).unwrap();
        assert_eq!(doc, serde_json::json!({"a": 2, "items": ["x", "y"], "meta": {"ok": true}}));
    }

    #[test]
    fn ignores_non_state_files() {
        assert!(merge_baper_state_json("notes/doc.md", b"# A", b"# B").is_none());
    }
}
