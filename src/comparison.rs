use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{CaptureWindow, EventKind, Report};

#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Identity {
    Same,
    Different,
    Unknown,
}

pub(crate) fn identity(base: &Report, other: &Report) -> Identity {
    let is_placeholder = |hash: &str| hash.bytes().all(|byte| byte == b'0');
    if is_placeholder(&base.sample_sha256) || is_placeholder(&other.sample_sha256) {
        Identity::Unknown
    } else if base.sample_sha256 == other.sample_sha256 {
        Identity::Same
    } else {
        Identity::Different
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Recording<'a> {
    case_id: &'a str,
    sample_sha256: &'a str,
    source: &'a str,
    capture_window: Option<&'a CaptureWindow>,
}

impl<'a> From<&'a Report> for Recording<'a> {
    fn from(report: &'a Report) -> Self {
        Self {
            case_id: &report.case_id,
            sample_sha256: &report.sample_sha256,
            source: &report.source,
            capture_window: report.capture_window.as_ref(),
        }
    }
}

#[derive(Serialize)]
struct Count {
    base: usize,
    other: usize,
    delta: isize,
}

impl Count {
    fn new(base: usize, other: usize) -> Self {
        Self {
            base,
            other,
            delta: other as isize - base as isize,
        }
    }
}

#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ProcessChange {
    Added,
    Removed,
    Changed,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProcessDelta<'a> {
    pub(crate) guid: &'a str,
    pub(crate) status: ProcessChange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) base_image: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) other_image: Option<&'a str>,
    pub(crate) base_events: usize,
    pub(crate) other_events: usize,
    pub(crate) delta: isize,
}

pub(crate) fn compute_process_deltas<'a>(
    base: &'a Report,
    other: &'a Report,
) -> Vec<ProcessDelta<'a>> {
    let mut guids: BTreeSet<&'a str> = base.processes.keys().map(String::as_str).collect();
    guids.extend(other.processes.keys().map(String::as_str));
    let mut deltas = Vec::new();
    for guid in guids {
        let left = base.processes.get(guid);
        let right = other.processes.get(guid);
        let base_events = left.map_or(0, |p| p.counts.values().sum());
        let other_events = right.map_or(0, |p| p.counts.values().sum());
        let base_image = left.and_then(|p| p.image.as_deref());
        let other_image = right.and_then(|p| p.image.as_deref());
        let status = match (left, right) {
            (None, Some(_)) => ProcessChange::Added,
            (Some(_), None) => ProcessChange::Removed,
            (Some(_), Some(_)) if base_events != other_events || base_image != other_image => {
                ProcessChange::Changed
            }
            _ => continue,
        };
        deltas.push(ProcessDelta {
            guid,
            status,
            base_image,
            other_image,
            base_events,
            other_events,
            delta: other_events as isize - base_events as isize,
        });
    }
    deltas
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Summary<'a> {
    kind: &'static str,
    schema_version: u32,
    sample_identity: Identity,
    base: Recording<'a>,
    other: Recording<'a>,
    total_events: Count,
    event_counts: BTreeMap<&'static str, Count>,
    processes: Count,
    unattributed_events: Count,
    processes_without_start: Count,
    processes_with_unseen_parent: Count,
    process_deltas: Vec<ProcessDelta<'a>>,
}

impl<'a> Summary<'a> {
    pub(crate) fn new(base: &'a Report, other: &'a Report) -> Self {
        let event_counts = EventKind::ALL
            .into_iter()
            .map(|kind| {
                let key = kind.key();
                (
                    key,
                    Count::new(
                        base.coverage.observed_kind_counts[key],
                        other.coverage.observed_kind_counts[key],
                    ),
                )
            })
            .collect();
        let process_deltas = compute_process_deltas(base, other);
        Self {
            kind: "vespdex-behavior-comparison",
            schema_version: 1,
            sample_identity: identity(base, other),
            base: base.into(),
            other: other.into(),
            total_events: Count::new(base.events.len(), other.events.len()),
            event_counts,
            processes: Count::new(base.processes.len(), other.processes.len()),
            unattributed_events: Count::new(
                base.unattributed_event_count,
                other.unattributed_event_count,
            ),
            processes_without_start: Count::new(
                base.coverage.processes_without_start,
                other.coverage.processes_without_start,
            ),
            processes_with_unseen_parent: Count::new(
                base.coverage.processes_with_unseen_parent,
                other.coverage.processes_with_unseen_parent,
            ),
            process_deltas,
        }
    }
}

pub(crate) fn render_markdown(base: &Report, other: &Report) -> String {
    use std::fmt::Write as _;

    let id_label = match identity(base, other) {
        Identity::Same => "same",
        Identity::Different => "different",
        Identity::Unknown => "unknown",
    };
    let mut out = String::new();
    let _ = writeln!(out, "# VespDex Telemetry Comparison");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Identity**: `{id_label}`");
    let _ = writeln!(
        out,
        "- **Base**: case=`{}` sha256=`{}` events={}",
        base.case_id,
        base.sample_sha256,
        base.events.len()
    );
    let _ = writeln!(
        out,
        "- **Other**: case=`{}` sha256=`{}` events={}",
        other.case_id,
        other.sample_sha256,
        other.events.len()
    );
    let _ = writeln!(out, "\n## Event & Coverage Counts\n");
    let _ = writeln!(
        out,
        "| Metric | Base | Other | Delta |\n| --- | ---: | ---: | ---: |"
    );
    let _ = writeln!(
        out,
        "| total_events | {} | {} | {:+} |",
        base.events.len(),
        other.events.len(),
        other.events.len() as isize - base.events.len() as isize
    );
    for kind in EventKind::ALL {
        let key = kind.key();
        let left = base.coverage.observed_kind_counts[key];
        let right = other.coverage.observed_kind_counts[key];
        let _ = writeln!(
            out,
            "| `{key}` | {left} | {right} | {:+} |",
            right as isize - left as isize
        );
    }
    let _ = writeln!(
        out,
        "| processes | {} | {} | {:+} |",
        base.processes.len(),
        other.processes.len(),
        other.processes.len() as isize - base.processes.len() as isize
    );
    let _ = writeln!(
        out,
        "| unattributed_events | {} | {} | {:+} |",
        base.unattributed_event_count,
        other.unattributed_event_count,
        other.unattributed_event_count as isize - base.unattributed_event_count as isize
    );
    let _ = writeln!(
        out,
        "| processes_without_start | {} | {} | {:+} |",
        base.coverage.processes_without_start,
        other.coverage.processes_without_start,
        other.coverage.processes_without_start as isize
            - base.coverage.processes_without_start as isize
    );
    let _ = writeln!(
        out,
        "| processes_with_unseen_parent | {} | {} | {:+} |",
        base.coverage.processes_with_unseen_parent,
        other.coverage.processes_with_unseen_parent,
        other.coverage.processes_with_unseen_parent as isize
            - base.coverage.processes_with_unseen_parent as isize
    );
    let deltas = compute_process_deltas(base, other);
    if !deltas.is_empty() {
        let _ = writeln!(out, "\n## Process Differences ({})\n", deltas.len());
        let _ = writeln!(
            out,
            "| Status | GUID | Process | Base | Other | Delta |\n| --- | --- | --- | ---: | ---: | ---: |"
        );
        for d in deltas {
            let st = match d.status {
                ProcessChange::Added => "added",
                ProcessChange::Removed => "removed",
                ProcessChange::Changed => "changed",
            };
            let proc_name = d.other_image.or(d.base_image).unwrap_or("-");
            let _ = writeln!(
                out,
                "| {st} | `{}` | `{}` | {} | {} | {:+} |",
                d.guid,
                proc_name.replace('`', "'"),
                d.base_events,
                d.other_events,
                d.delta
            );
        }
    }
    let _ = writeln!(
        out,
        "\n> Neutral telemetry comparison; provides no malware verdict."
    );
    out
}

pub(crate) fn render_text_summary(base: &Report, other: &Report) -> String {
    let sum = Summary::new(base, other);
    let identity_label = match sum.sample_identity {
        Identity::Same => "same",
        Identity::Different => "different",
        Identity::Unknown => "unknown",
    };
    format!(
        "VespDex Comparison\nbase={} events={} unattributed={} missing_start={} unseen_parent={}\nother={} events={} unattributed={} missing_start={} unseen_parent={} (delta={:+})\nsample_identity={identity_label}\nprocesses: base={} other={} delta={:+}\nNeutral telemetry comparison; provides no malware verdict.\n",
        base.case_id,
        sum.total_events.base,
        sum.unattributed_events.base,
        sum.processes_without_start.base,
        sum.processes_with_unseen_parent.base,
        other.case_id,
        sum.total_events.other,
        sum.unattributed_events.other,
        sum.processes_without_start.other,
        sum.processes_with_unseen_parent.other,
        sum.total_events.delta,
        sum.processes.base,
        sum.processes.other,
        sum.processes.delta,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_markdown_is_neutral_and_tracks_deltas() {
        let report = crate::demo_report().unwrap();
        let md = render_markdown(&report, &report);
        assert!(md.contains("# VespDex Telemetry Comparison"));
        assert!(md.contains("processes_without_start"));
        assert!(md.contains("Neutral telemetry comparison; provides no malware verdict."));
        let txt = render_text_summary(&report, &report);
        assert!(txt.contains("missing_start="));
        assert!(txt.contains("unseen_parent="));
    }
}
