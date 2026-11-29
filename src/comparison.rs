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
