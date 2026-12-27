use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn payload(n: usize) -> Vec<u16> {
    (0..n).map(|i| 0x4e00 + i as u16).collect()
}
pub fn differences(n: usize, got: &[u16]) -> (usize, usize, bool) {
    let mut seen = vec![false; n];
    let mut extra = 0;
    let mut order = true;
    let mut last = None;
    for u in got {
        let i = u.wrapping_sub(0x4e00) as usize;
        if i >= n || seen[i] {
            extra += 1;
            continue;
        }
        if last.is_some_and(|prev| i < prev) {
            order = false;
        }
        last = Some(i);
        seen[i] = true;
    }
    (seen.iter().filter(|x| !**x).count(), extra, !order)
}
pub struct Mirror {
    pub field: usize,
    pub pastes: u32,
    pub live: u32,
    pub focused: bool,
    pub units: Vec<u16>,
}
pub fn decode(title: &str, tag: &str) -> Option<Mirror> {
    let mut parts = title.split('|');
    if parts.next()? != tag {
        return None;
    }
    let result = Mirror {
        field: parts.next()?.parse().ok()?,
        pastes: parts.next()?.parse().ok()?,
        live: parts.next()?.parse().ok()?,
        focused: parts.next()? == "1",
        units: parts.next()?.encode_utf16().collect(),
    };
    parts.next()?.starts_with("END").then_some(result)
}

pub fn relation(map: &HashMap<u32, u32>, reader: u32, target: u32) -> &'static str {
    if reader == 0 || target == 0 {
        return "unknown";
    }
    if reader == target {
        return "same";
    }
    let ancestor = |mut a, b| {
        for _ in 0..32 {
            let Some(&p) = map.get(&a) else {
                break;
            };
            if p == b {
                return true;
            }
            if p == 0 || p == a {
                break;
            }
            a = p;
        }
        false
    };
    if ancestor(reader, target) {
        "descendant"
    } else if ancestor(target, reader) {
        "ancestor"
    } else if !map.contains_key(&reader) || !map.contains_key(&target) {
        "unknown"
    } else if map[&reader] != 0 && map[&reader] == map[&target] {
        "sibling"
    } else {
        "no_direct_lineage"
    }
}

// A browser metric records a format read attempt, not every system API call.
pub fn read_trace(events: &[Value], pid: u32) -> Option<Value> {
    let mark = |name: &str| {
        events
            .iter()
            .find(|e| e["name"] == name)?
            .get("ts")?
            .as_f64()
    };
    let (start, end) = (mark("PasteBefore")?, mark("PasteAfter")?);
    let mut times: Vec<_> = events
        .iter()
        .filter(|e| {
            e["pid"] == pid
                && e["ph"] != "E"
                && (e["name"] == "Clipboard.Read"
                    || (e["cat"]
                        .as_str()
                        .is_some_and(|s| s.contains("histogram_samples"))
                        && e["args"].to_string().contains("\"Clipboard.Read\"")))
        })
        .filter_map(|e| e["ts"].as_f64())
        .filter(|t| *t >= start && *t <= end)
        .map(|t| (t - start) / 1000.)
        .collect();
    if times.is_empty() {
        return None;
    }
    times.sort_by(f64::total_cmp);
    let intervals: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).collect();
    Some(
        json!({"status":"MEASURED","metric":"Clipboard.Read","count":times.len(),"ms":times,"interval_ms":intervals}),
    )
}

// Export only boolean mode transitions inside two page-generated time marks.
pub fn mode_trace(events: &[Value], pid: u32) -> Result<Value> {
    let mark = |name: &str| {
        events
            .iter()
            .find(|e| e["name"] == name)
            .and_then(|e| e["ts"].as_f64())
    };
    let (Some(start), Some(end)) = (mark("ProbeBefore"), mark("ProbeAfter")) else {
        anyhow::bail!("timing marks")
    };
    ensure!(start < end, "reversed marks");
    let mut transitions = vec![];
    for e in events {
        if e["pid"] != pid || e["name"] != "WebContentsImpl::SetAccessibilityMode" {
            continue;
        }
        let (Some(t), Some(prev), Some(mode)) = (
            e["ts"].as_f64(),
            e["args"]["previous_mode"].as_str(),
            e["args"]["mode"].as_str(),
        ) else {
            continue;
        };
        if !(start..=end).contains(&t) {
            continue;
        }
        let web = |s: &str| s.contains("kWebContents");
        transitions.push(json!({"ms":(t-start)/1000.,"web_before":web(prev),"web_after":web(mode),"screen_reader":mode.contains("kScreenReader")}));
    }
    ensure!(!transitions.is_empty(), "no mode evidence");
    Ok(
        json!({"status":"MEASURED","scope":"browser process during focus query",
        "web_enabled_transition":transitions.iter().any(|e|e["web_before"]==false && e["web_after"]==true),"modes":transitions}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_duplicates_and_order() {
        let sent = payload(320);
        assert_eq!(differences(320, &sent), (0, 0, false));
        assert_eq!(differences(320, &[]), (320, 0, false));
        let mut changed = sent.clone();
        changed.swap(2, 310);
        assert_eq!(differences(320, &changed), (0, 0, true));
        changed[2] = changed[1];
        assert_eq!(differences(320, &changed), (1, 1, true));
        assert_eq!(differences(320, &sent[1..]), (1, 0, false));
    }
    #[test]
    fn isolated_mirror() {
        assert!(decode("x|0|1|1|1|abc|END", "other").is_none());
        assert!(decode("x|0|1|1|1|abc", "x").is_none());
        assert_eq!(
            decode("x|1|1|1|1|一二|END - app", "x").unwrap().units,
            [0x4e00, 0x4e8c]
        );
    }
    #[test]
    fn trace_is_scoped() {
        let events = [
            json!({"name":"PasteBefore","ts":1000}),
            json!({"name":"PasteAfter","ts":6000}),
            json!({"name":"Clipboard.Read","pid":20,"ts":1500}),
            json!({"name":"Clipboard.Read","pid":30,"ts":2500}),
            json!({"name":"Clipboard.Read","pid":20,"ts":3500}),
            json!({"name":"Clipboard.Read","pid":20,"ts":7000}),
        ];
        let data = read_trace(&events, 20).unwrap();
        assert_eq!(data["count"], 2);
        assert_eq!(data["interval_ms"][0], 2.0);
        assert!(read_trace(&events, 40).is_none());
        assert!(mode_trace(&events, 20).is_err());
    }
    #[test]
    fn family() {
        let tree = HashMap::from([(2, 1), (3, 2), (4, 3), (5, 3)]);
        assert_eq!(relation(&tree, 4, 2), "descendant");
        assert_eq!(relation(&tree, 3, 4), "ancestor");
        assert_eq!(relation(&tree, 4, 5), "sibling");
        assert_eq!(relation(&tree, 0, 0), "unknown");
    }
}
