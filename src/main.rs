use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

mod comparison;
mod csv_export;
#[cfg(windows)]
mod gui;
mod sysmon_xml;
mod terminal;

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EVENTS: usize = 2_000;
const MAX_DETAIL: usize = 1_024;
const REPORT_KIND: &str = "asphdex-behavior-report";

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliFormat {
    Json,
    Jsonl,
    Csv,
    Summary,
    Md,
    Tree,
    Dot,
    Stats,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum EventKindArg {
    ProcessStart,
    FileWrite,
    RegistryWrite,
    NetworkConnection,
    DnsQuery,
}

impl EventKindArg {
    fn into_kind(self) -> EventKind {
        match self {
            Self::ProcessStart => EventKind::ProcessStart,
            Self::FileWrite => EventKind::FileWrite,
            Self::RegistryWrite => EventKind::RegistryWrite,
            Self::NetworkConnection => EventKind::NetworkConnection,
            Self::DnsQuery => EventKind::DnsQuery,
        }
    }
}

#[derive(Parser)]
#[command(version, about = "Analyze recorded runtime telemetry offline")]
struct Args {
    /// Version 1 telemetry capture JSON, behavior report JSON, Sysmon XML, or '-' for stdin
    #[arg(required_unless_present_any = ["gui", "demo"], conflicts_with = "demo")]
    capture: Option<PathBuf>,
    /// Open or analyze the built-in synthetic example
    #[arg(long)]
    demo: bool,
    /// Compare the recording to a second JSON capture or report
    #[arg(long, value_name = "OTHER", conflicts_with_all = ["gui", "demo", "list_processes"])]
    compare: Option<PathBuf>,
    /// Merge events from one or more additional JSON captures or reports chronologically
    #[arg(long, value_name = "OTHER", conflicts_with_all = ["gui", "demo", "compare", "list_processes"])]
    merge: Vec<PathBuf>,
    /// Output format (json preserves the complete asphdex-behavior-report v1 schema)
    #[arg(short, long, value_enum, default_value_t = CliFormat::Json, conflicts_with_all = ["gui", "validate", "list_processes"])]
    format: CliFormat,
    /// Filter events by kind when exporting non-JSON formats
    #[arg(long = "kind", value_enum, conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    kind: Option<EventKindArg>,
    /// Filter events by process GUID when exporting non-JSON formats
    #[arg(long = "process", value_name = "GUID", conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    process: Option<String>,
    /// Expand --process filtering to include all descendant child processes
    #[arg(long, requires = "process", conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    subtree: bool,
    /// Keep events at or after this RFC3339 timestamp in non-JSON exports
    #[arg(long, value_name = "RFC3339", conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    since: Option<String>,
    /// Keep events at or before this RFC3339 timestamp in non-JSON exports
    #[arg(long, value_name = "RFC3339", conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    until: Option<String>,
    /// Case-insensitive substring filter across event details, kinds, and process GUIDs in non-JSON exports
    #[arg(long, value_name = "QUERY", conflicts_with_all = ["gui", "validate", "compare", "list_processes"])]
    search: Option<String>,
    /// List Sysmon Event ID 1 root process candidates from a Sysmon .xml file
    #[arg(long, conflicts_with_all = ["gui", "demo", "validate", "compare", "process_guid"])]
    list_processes: bool,
    /// Root Sysmon ProcessGuid to extract from a Sysmon .xml file
    #[arg(long, value_name = "GUID", conflicts_with_all = ["gui", "demo", "list_processes"])]
    process_guid: Option<String>,
    /// Case identifier used when converting a Sysmon .xml capture
    #[arg(long, value_name = "ID", default_value = "sysmon-case", conflicts_with_all = ["gui", "demo"])]
    case_id: String,
    /// Save the output to a new file instead of writing to stdout
    #[arg(short, long, conflicts_with = "gui")]
    output: Option<PathBuf>,
    /// Validate a telemetry capture or behavior report without writing report JSON
    #[arg(long, conflicts_with_all = ["gui", "output", "compare"])]
    validate: bool,
    /// Open the Windows desktop workspace
    #[arg(long)]
    gui: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Capture {
    schema_version: u32,
    case_id: String,
    sample_sha256: String,
    source: String,
    capture_window: Option<CaptureWindow>,
    events: Vec<Event>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReportInput {
    schema_version: u32,
    case_id: String,
    sample_sha256: String,
    source: String,
    capture_window: Option<CaptureWindow>,
    events: Vec<Event>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CaptureWindow {
    start: String,
    end: String,
}

impl CaptureWindow {
    fn bounds(&self) -> Result<(OffsetDateTime, OffsetDateTime)> {
        let start =
            OffsetDateTime::parse(&self.start, &Rfc3339).context("invalid capture start")?;
        let end = OffsetDateTime::parse(&self.end, &Rfc3339).context("invalid capture end")?;
        ensure!(start <= end, "capture end precedes capture start");
        Ok((start, end))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Event {
    timestamp: String,
    #[cfg(windows)]
    #[serde(skip)]
    elapsed: time::Duration,
    kind: EventKind,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_process_guid: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum EventKind {
    ProcessStart,
    FileWrite,
    RegistryWrite,
    NetworkConnection,
    DnsQuery,
}

impl EventKind {
    const ALL: [Self; 5] = [
        Self::ProcessStart,
        Self::FileWrite,
        Self::RegistryWrite,
        Self::NetworkConnection,
        Self::DnsQuery,
    ];

    fn key(self) -> &'static str {
        match self {
            Self::ProcessStart => "process-start",
            Self::FileWrite => "file-write",
            Self::RegistryWrite => "registry-write",
            Self::NetworkConnection => "network-connection",
            Self::DnsQuery => "dns-query",
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    kind: &'static str,
    schema_version: u32,
    case_id: String,
    sample_sha256: String,
    source: String,
    tool: &'static str,
    tool_version: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_window: Option<CaptureWindow>,
    counts: BTreeMap<&'static str, usize>,
    processes: BTreeMap<String, ProcessSummary>,
    unattributed_event_count: usize,
    coverage: Coverage,
    events: Vec<Event>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Coverage {
    completeness: &'static str,
    observed_kind_counts: BTreeMap<&'static str, usize>,
    processes_without_start: usize,
    processes_with_unseen_parent: usize,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessSummary {
    image: Option<String>,
    parent_process_guid: Option<String>,
    counts: BTreeMap<&'static str, usize>,
}

fn normalize_guid(value: &str) -> Result<String> {
    let guid = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(value);
    ensure!(
        guid.len() == 36
            && guid.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
            && guid != "00000000-0000-0000-0000-000000000000",
        "invalid process GUID"
    );
    Ok(guid.to_ascii_lowercase())
}

fn read_recording(path: &Path) -> Result<Capture> {
    #[derive(Deserialize)]
    struct RecordingFormat {
        kind: Option<String>,
    }

    ensure!(
        path.metadata()?.is_file(),
        "recording must be a regular file"
    );
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "recording must be a regular file");
    ensure!(metadata.len() <= MAX_BYTES, "capture exceeds 4 MiB");
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "capture exceeds 4 MiB");
    let format: RecordingFormat =
        serde_json::from_slice(&bytes).context("invalid recording JSON")?;
    let Some(kind) = format.kind else {
        return serde_json::from_slice(&bytes).context("invalid telemetry capture JSON");
    };
    ensure!(kind == REPORT_KIND, "unsupported behavior report kind");
    let report: ReportInput =
        serde_json::from_slice(&bytes).context("invalid behavior report JSON")?;
    // Analyze events again so stored counts, trees and coverage cannot override them.
    Ok(Capture {
        schema_version: report.schema_version,
        case_id: report.case_id,
        sample_sha256: report.sample_sha256,
        source: report.source,
        capture_window: report.capture_window,
        events: report.events,
    })
}

fn validate_process_relationships(processes: &BTreeMap<String, ProcessSummary>) -> Result<()> {
    let mut checked = HashSet::new();
    for guid in processes.keys() {
        let mut current = Some(guid.as_str());
        let mut path = HashSet::new();
        while let Some(guid) = current {
            if checked.contains(guid) {
                break;
            }
            ensure!(
                path.insert(guid),
                "cycle in recorded process ancestry at {guid}"
            );
            current = processes
                .get(guid)
                .and_then(|process| process.parent_process_guid.as_deref());
        }
        checked.extend(path);
    }
    Ok(())
}

fn analyze(capture: Capture) -> Result<Report> {
    ensure!(
        capture.schema_version == 1,
        "unsupported capture schema version"
    );
    ensure!(
        (1..=64).contains(&capture.case_id.len())
            && capture
                .case_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "case ID must contain 1–64 ASCII letters, digits, hyphens or underscores"
    );
    ensure!(
        capture.sample_sha256.len() == 64
            && capture.sample_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid sample SHA-256"
    );
    ensure!(
        !capture.source.trim().is_empty()
            && capture.source.len() <= 128
            && !capture.source.chars().any(char::is_control),
        "invalid capture source"
    );
    ensure!(capture.events.len() <= MAX_EVENTS, "too many events");

    let bounds = capture
        .capture_window
        .as_ref()
        .map(CaptureWindow::bounds)
        .transpose()?;
    let mut timeline = Vec::with_capacity(capture.events.len());
    let mut counts = BTreeMap::new();
    let mut processes = BTreeMap::<String, ProcessSummary>::new();
    let mut unattributed_event_count = 0;
    for (index, mut event) in capture.events.into_iter().enumerate() {
        ensure!(
            !event.detail.trim().is_empty()
                && event.detail.len() <= MAX_DETAIL
                && !event.detail.chars().any(char::is_control),
            "invalid detail in event {}",
            index + 1
        );
        let timestamp = OffsetDateTime::parse(&event.timestamp, &Rfc3339)
            .with_context(|| format!("invalid RFC 3339 timestamp in event {}", index + 1))?;
        if let Some((start, end)) = bounds {
            ensure!(
                (start..=end).contains(&timestamp),
                "event {} is outside the capture window",
                index + 1
            );
        }
        event.process_guid = event
            .process_guid
            .as_deref()
            .map(normalize_guid)
            .transpose()
            .with_context(|| format!("invalid processGuid in event {}", index + 1))?;
        event.parent_process_guid = event
            .parent_process_guid
            .as_deref()
            .map(normalize_guid)
            .transpose()
            .with_context(|| format!("invalid parentProcessGuid in event {}", index + 1))?;
        if let Some(parent) = &event.parent_process_guid {
            ensure!(
                matches!(event.kind, EventKind::ProcessStart)
                    && event
                        .process_guid
                        .as_ref()
                        .is_some_and(|guid| guid != parent),
                "invalid parent attribution in event {}",
                index + 1
            );
        }
        *counts.entry(event.kind.key()).or_insert(0) += 1;
        if let Some(guid) = &event.process_guid {
            let process = processes.entry(guid.clone()).or_default();
            *process.counts.entry(event.kind.key()).or_insert(0) += 1;
            if matches!(event.kind, EventKind::ProcessStart) {
                ensure!(
                    process.image.is_none(),
                    "duplicate process start in event {}",
                    index + 1
                );
                process.image = Some(event.detail.clone());
                process
                    .parent_process_guid
                    .clone_from(&event.parent_process_guid);
            }
        } else {
            unattributed_event_count += 1;
        }
        timeline.push((timestamp, event));
    }
    validate_process_relationships(&processes)?;
    timeline.sort_by_key(|(timestamp, _)| *timestamp);
    #[cfg(windows)]
    if let Some((start, _)) = timeline.first() {
        let start = *start;
        for (timestamp, event) in &mut timeline {
            event.elapsed = *timestamp - start;
        }
    }
    let coverage = Coverage {
        // The report knows which events it saw, but not what the collector missed.
        completeness: "unknown",
        observed_kind_counts: EventKind::ALL
            .into_iter()
            .map(|kind| {
                (
                    kind.key(),
                    counts.get(kind.key()).copied().unwrap_or_default(),
                )
            })
            .collect(),
        processes_without_start: processes
            .values()
            .filter(|process| process.image.is_none())
            .count(),
        processes_with_unseen_parent: processes
            .values()
            .filter(|process| {
                process
                    .parent_process_guid
                    .as_ref()
                    .is_some_and(|parent| !processes.contains_key(parent))
            })
            .count(),
    };

    Ok(Report {
        kind: REPORT_KIND,
        schema_version: 1,
        case_id: capture.case_id,
        sample_sha256: capture.sample_sha256.to_ascii_lowercase(),
        source: capture.source,
        tool: env!("CARGO_PKG_NAME"),
        tool_version: env!("CARGO_PKG_VERSION"),
        capture_window: capture.capture_window,
        counts,
        processes,
        unattributed_event_count,
        coverage,
        events: timeline.into_iter().map(|(_, event)| event).collect(),
    })
}

fn encoded_report(report: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(report)?;
    ensure!((bytes.len() as u64) < MAX_BYTES, "report exceeds 4 MiB");
    bytes.push(b'\n');
    Ok(bytes)
}

fn demo_report() -> Result<Report> {
    analyze(serde_json::from_str(include_str!(
        "../examples/capture.json"
    ))?)
}

fn combine_sources(primary: &str, secondary: &str) -> String {
    let a = primary.trim();
    let b = secondary.trim();
    if a.is_empty() {
        return b.to_owned();
    }
    if b.is_empty() || a.eq_ignore_ascii_case(b) {
        return a.to_owned();
    }
    let combined = format!("{a} + {b}");
    if combined.len() <= 256 {
        combined
    } else {
        a.to_owned()
    }
}

fn merge_capture_windows(
    primary: Option<CaptureWindow>,
    secondary: Option<CaptureWindow>,
) -> Result<Option<CaptureWindow>> {
    match (primary, secondary) {
        (Some(a), Some(b)) => {
            let (a_start, a_end) = a.bounds()?;
            let (b_start, b_end) = b.bounds()?;
            let start = if a_start <= b_start { a.start } else { b.start };
            let end = if a_end >= b_end { a.end } else { b.end };
            Ok(Some(CaptureWindow { start, end }))
        }
        _ => Ok(None),
    }
}

fn event_identity(event: &Event) -> (String, &'static str, String, Option<String>, Option<String>) {
    let guid = event
        .process_guid
        .as_deref()
        .and_then(|g| normalize_guid(g).ok())
        .or_else(|| event.process_guid.clone());
    let parent = event
        .parent_process_guid
        .as_deref()
        .and_then(|g| normalize_guid(g).ok())
        .or_else(|| event.parent_process_guid.clone());
    (
        event.timestamp.clone(),
        event.kind.key(),
        event.detail.clone(),
        guid,
        parent,
    )
}

fn merge_captures(primary: Capture, secondary: Capture) -> Result<Capture> {
    ensure!(
        primary.schema_version == 1 && secondary.schema_version == 1,
        "unsupported capture schema version"
    );
    let zero_hash = "0".repeat(64);
    let sample_sha256 = if primary
        .sample_sha256
        .eq_ignore_ascii_case(&secondary.sample_sha256)
    {
        primary.sample_sha256.to_ascii_lowercase()
    } else if primary.sample_sha256 == zero_hash {
        secondary.sample_sha256.to_ascii_lowercase()
    } else if secondary.sample_sha256 == zero_hash {
        primary.sample_sha256.to_ascii_lowercase()
    } else {
        anyhow::bail!(
            "cannot merge recordings with different sample SHA-256 hashes ({} vs {})",
            primary.sample_sha256,
            secondary.sample_sha256
        );
    };

    let capture_window = merge_capture_windows(primary.capture_window, secondary.capture_window)?;
    let source = combine_sources(&primary.source, &secondary.source);

    let mut seen_events = HashSet::new();
    let mut primary_starts = HashSet::new();
    let mut events = Vec::with_capacity(primary.events.len() + secondary.events.len());

    for event in primary.events {
        if matches!(event.kind, EventKind::ProcessStart)
            && let Some(guid) = event
                .process_guid
                .as_deref()
                .and_then(|g| normalize_guid(g).ok())
        {
            primary_starts.insert(guid);
        }
        seen_events.insert(event_identity(&event));
        events.push(event);
    }

    for event in secondary.events {
        if matches!(event.kind, EventKind::ProcessStart)
            && let Some(guid) = event
                .process_guid
                .as_deref()
                .and_then(|g| normalize_guid(g).ok())
            && primary_starts.contains(&guid)
        {
            continue;
        }
        let id = event_identity(&event);
        if seen_events.insert(id) {
            events.push(event);
        }
    }

    Ok(Capture {
        schema_version: 1,
        case_id: primary.case_id,
        sample_sha256,
        source,
        capture_window,
        events,
    })
}

fn save_report(report: &Report, destination: &Path) -> Result<()> {
    save_report_bytes(&encoded_report(report)?, destination)
}

fn save_report_bytes(bytes: &[u8], destination: &Path) -> Result<()> {
    ensure!(
        destination.file_name().is_some(),
        "select a report filename"
    );
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".vespdex-report-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .context("could not create a temporary report beside the destination")?;
    staged
        .write_all(bytes)
        .context("could not write the report")?;
    staged
        .as_file()
        .sync_all()
        .context("could not flush the report")?;
    staged
        .persist_noclobber(destination)
        .map_err(|failure| failure.error)
        .with_context(|| format!("could not save a new report at {}", destination.display()))?;
    Ok(())
}

pub(crate) fn collect_process_subtree(report: &Report, root_guid: &str) -> HashSet<String> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (guid, summary) in &report.processes {
        if let Some(parent) = summary.parent_process_guid.as_deref() {
            children.entry(parent).or_default().push(guid.as_str());
        }
    }
    let mut included = HashSet::new();
    let mut stack = vec![root_guid];
    while let Some(curr) = stack.pop() {
        if !included.insert(curr.to_owned()) {
            continue;
        }
        if let Some(kids) = children.get(curr) {
            for &kid in kids {
                if !included.contains(kid) {
                    stack.push(kid);
                }
            }
        }
    }
    included
}

fn render_summary(report: &Report, events: &[&Event], filtered: bool, markdown: bool) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if markdown {
        let _ = writeln!(out, "# VespDex Behavior Summary (`{}`)", report.case_id);
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- **Schema**: `{}` v{}",
            report.kind, report.schema_version
        );
        let _ = writeln!(out, "- **Sample SHA-256**: `{}`", report.sample_sha256);
        let _ = writeln!(out, "- **Source**: `{}`", report.source);
        if let Some(window) = &report.capture_window {
            let _ = writeln!(
                out,
                "- **Capture window**: `{}` .. `{}`",
                window.start, window.end
            );
        }
        let _ = writeln!(
            out,
            "- **Events**: {}{} (unattributed={}, processes={}, completeness={})",
            events.len(),
            if filtered {
                format!(" of {}", report.events.len())
            } else {
                String::new()
            },
            report.unattributed_event_count,
            report.processes.len(),
            report.coverage.completeness
        );
        let _ = writeln!(
            out,
            "- **Coverage note**: Missing start={}, unseen parent={}",
            report.coverage.processes_without_start, report.coverage.processes_with_unseen_parent
        );
        let _ = writeln!(out, "\n## Observed Kind Counts\n");
        let _ = writeln!(out, "| Event kind | Count |\n| --- | ---: |");
        for (kind, count) in &report.coverage.observed_kind_counts {
            let _ = writeln!(out, "| `{kind}` | {count} |");
        }
        if !report.processes.is_empty() {
            let _ = writeln!(
                out,
                "\n## Observed Processes ({})\n",
                report.processes.len()
            );
            let _ = writeln!(
                out,
                "| GUID | Image | Parent GUID | Events |\n| --- | --- | --- | ---: |"
            );
            for (guid, proc) in &report.processes {
                let total: usize = proc.counts.values().sum();
                let image = proc.image.as_deref().unwrap_or("-");
                let parent = proc.parent_process_guid.as_deref().unwrap_or("-");
                let _ = writeln!(
                    out,
                    "| `{guid}` | `{}` | `{parent}` | {total} |",
                    image.replace('`', "'")
                );
            }
        }
        if !events.is_empty() {
            let _ = writeln!(out, "\n## Events ({})\n", events.len());
            for event in events.iter().take(100) {
                let _ = writeln!(
                    out,
                    "- `{}` `{}` — `{}`",
                    event.timestamp,
                    event.kind.key(),
                    event.detail.replace('`', "'")
                );
            }
            if events.len() > 100 {
                let _ = writeln!(out, "- ... ({} more events omitted)", events.len() - 100);
            }
        }
        let _ = writeln!(
            out,
            "\n> Neutral telemetry record; provides no malware verdict."
        );
    } else {
        let _ = writeln!(
            out,
            "VespDex case={} sha256={} source={}",
            report.case_id, report.sample_sha256, report.source
        );
        let _ = writeln!(
            out,
            "events={}{} processes={} unattributed={} completeness={} missing_start={} unseen_parent={}",
            events.len(),
            if filtered {
                format!("/{}", report.events.len())
            } else {
                String::new()
            },
            report.processes.len(),
            report.unattributed_event_count,
            report.coverage.completeness,
            report.coverage.processes_without_start,
            report.coverage.processes_with_unseen_parent
        );
        for (kind, count) in &report.coverage.observed_kind_counts {
            let _ = writeln!(out, "  {kind:<20} {count}");
        }
        for event in events {
            let guid = event.process_guid.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "  {}  {:<18}  {}  {}",
                event.timestamp,
                event.kind.key(),
                guid,
                event.detail
            );
        }
    }
    out
}

pub(crate) struct TelemetryStats<'a> {
    pub(crate) total: usize,
    pub(crate) attributed: usize,
    pub(crate) unattributed: usize,
    pub(crate) observed_span: Option<(&'a str, &'a str)>,
    pub(crate) kind_counts: Vec<(EventKind, usize, f64)>,
    pub(crate) top_processes: Vec<(&'a str, usize, &'a str)>,
}

pub(crate) fn compute_stats<'a>(report: &'a Report, events: &[&'a Event]) -> TelemetryStats<'a> {
    let total = events.len();
    let attributed = events.iter().filter(|e| e.process_guid.is_some()).count();
    let unattributed = total.saturating_sub(attributed);
    let observed_span = match (events.first(), events.last()) {
        (Some(first), Some(last)) => Some((first.timestamp.as_str(), last.timestamp.as_str())),
        _ => None,
    };
    let mut raw_kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut per_proc: BTreeMap<&str, usize> = BTreeMap::new();
    for ev in events {
        *raw_kinds.entry(ev.kind.key()).or_insert(0) += 1;
        if let Some(guid) = ev.process_guid.as_deref() {
            *per_proc.entry(guid).or_insert(0) += 1;
        }
    }
    let kind_counts = EventKind::ALL
        .into_iter()
        .map(|kind| {
            let count = raw_kinds.get(kind.key()).copied().unwrap_or(0);
            let pct = if total > 0 {
                (count as f64) * 100.0 / (total as f64)
            } else {
                0.0
            };
            (kind, count, pct)
        })
        .collect();
    let mut ranked: Vec<(&str, usize)> = per_proc.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let top_processes = ranked
        .into_iter()
        .take(10)
        .map(|(guid, count)| {
            let image = report
                .processes
                .get(guid)
                .and_then(|s| s.image.as_deref())
                .unwrap_or("(no recorded process-start)");
            (guid, count, image)
        })
        .collect();
    TelemetryStats {
        total,
        attributed,
        unattributed,
        observed_span,
        kind_counts,
        top_processes,
    }
}

pub(crate) fn render_stats(report: &Report, events: &[&Event], filtered: bool) -> String {
    use std::fmt::Write as _;

    let stats = compute_stats(report, events);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "VespDex Telemetry Statistics · case={} sha256={} source={}",
        report.case_id, report.sample_sha256, report.source
    );
    let _ = writeln!(
        out,
        "events={}{} attributed={} unattributed={} processes={} completeness={}",
        stats.total,
        if filtered {
            format!("/{}", report.events.len())
        } else {
            String::new()
        },
        stats.attributed,
        stats.unattributed,
        report.processes.len(),
        report.coverage.completeness
    );
    let _ = writeln!(
        out,
        "coverage: missing_start={} unseen_parent={}",
        report.coverage.processes_without_start, report.coverage.processes_with_unseen_parent
    );
    if let Some((first, last)) = stats.observed_span {
        let _ = writeln!(out, "observed_span: {first} .. {last}");
    }
    let _ = writeln!(out, "kinds:");
    for (kind, count, pct) in &stats.kind_counts {
        let _ = writeln!(out, "  {:<20} {:>5} ({pct:>5.1}%)", kind.key(), count);
    }
    if !stats.top_processes.is_empty() {
        let _ = writeln!(out, "top_processes:");
        for (guid, count, image) in &stats.top_processes {
            let short = &guid[..guid.len().min(8)];
            let _ = writeln!(out, "  {short}  {count:>5}  {image}");
        }
    }
    let _ = writeln!(
        out,
        "Neutral telemetry statistics; provides no malware verdict."
    );
    out
}

pub(crate) fn render_jsonl(events: &[&Event]) -> Result<String> {
    let mut out = String::new();
    for event in events {
        out.push_str(&serde_json::to_string(event)?);
        out.push('\n');
    }
    Ok(out)
}

fn write_output(bytes: &[u8], destination: Option<&PathBuf>) -> Result<()> {
    if let Some(dest) = destination {
        save_report_bytes(bytes, dest)?;
    } else {
        io::stdout().lock().write_all(bytes)?;
    }
    Ok(())
}

fn read_bounded_stdin() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("unable to read capture from stdin")?;
    ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "stdin capture exceeds 4 MiB"
    );
    ensure!(!bytes.is_empty(), "stdin capture is empty");
    Ok(bytes)
}

fn read_recording_bytes(bytes: &[u8]) -> Result<Capture> {
    let mut temp = tempfile::NamedTempFile::new().context("unable to stage capture bytes")?;
    temp.write_all(bytes)?;
    temp.flush()?;
    read_recording(temp.path())
}

fn is_xml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml"))
}

fn parse_rfc3339_arg(flag: &str, raw: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(raw.trim(), &Rfc3339)
        .with_context(|| format!("invalid RFC3339 timestamp for {flag}: {raw}"))
}

fn included_processes(report: &Report, events: &[&Event], filtered: bool) -> HashSet<String> {
    if !filtered {
        return report.processes.keys().cloned().collect();
    }
    let mut included = HashSet::new();
    for event in events {
        if let Some(mut cursor) = event.process_guid.clone() {
            while included.insert(cursor.clone()) {
                let Some(parent) = report
                    .processes
                    .get(&cursor)
                    .and_then(|summary| summary.parent_process_guid.clone())
                else {
                    break;
                };
                cursor = parent;
            }
        }
    }
    included
}

pub(crate) fn render_tree(report: &Report, events: &[&Event], filtered: bool) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "VespDex Process Tree · case={} sha256={} events={}{}",
        report.case_id,
        report.sample_sha256,
        events.len(),
        if filtered {
            format!("/{}", report.events.len())
        } else {
            String::new()
        }
    );

    let included = included_processes(report, events, filtered);
    if included.is_empty() {
        let _ = writeln!(out, "(no attributed processes in selection)");
        return out;
    }

    let mut filtered_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for event in events {
        if let Some(guid) = event.process_guid.as_deref() {
            *filtered_counts.entry(guid).or_insert(0) += 1;
        }
    }

    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut roots: Vec<String> = Vec::new();
    for guid in report.processes.keys() {
        if !included.contains(guid) {
            continue;
        }
        let parent = report
            .processes
            .get(guid)
            .and_then(|summary| summary.parent_process_guid.as_ref())
            .filter(|parent| included.contains(*parent));
        if let Some(parent_guid) = parent {
            children
                .entry(parent_guid.clone())
                .or_default()
                .push(guid.clone());
        } else {
            roots.push(guid.clone());
        }
    }

    struct TreeContext<'a> {
        report: &'a Report,
        children: &'a BTreeMap<String, Vec<String>>,
        filtered_counts: &'a BTreeMap<&'a str, usize>,
        filtered: bool,
    }

    fn write_branch(
        ctx: &TreeContext<'_>,
        out: &mut String,
        guid: &str,
        prefix: &str,
        is_last: bool,
        is_root: bool,
        visited: &mut HashSet<String>,
    ) {
        use std::fmt::Write as _;

        if !visited.insert(guid.to_owned()) {
            return;
        }
        let summary = ctx.report.processes.get(guid);
        let image = summary
            .and_then(|s| s.image.as_deref())
            .unwrap_or("(no recorded process-start)");
        let total_events: usize = summary.map(|s| s.counts.values().sum()).unwrap_or(0);
        let count_label = if ctx.filtered {
            let matched = ctx.filtered_counts.get(guid).copied().unwrap_or(0);
            format!("{matched}/{total_events} events")
        } else {
            format!("{total_events} events")
        };
        let connector = if is_root {
            ""
        } else if is_last {
            "└── "
        } else {
            "├── "
        };
        let _ = writeln!(out, "{prefix}{connector}{guid} [{image}] ({count_label})");
        if let Some(kids) = ctx.children.get(guid) {
            let next_prefix = if is_root {
                prefix.to_owned()
            } else if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            for (idx, kid) in kids.iter().enumerate() {
                write_branch(
                    ctx,
                    out,
                    kid,
                    &next_prefix,
                    idx + 1 == kids.len(),
                    false,
                    visited,
                );
            }
        }
    }

    let ctx = TreeContext {
        report,
        children: &children,
        filtered_counts: &filtered_counts,
        filtered,
    };
    let mut visited = HashSet::new();
    for (idx, root) in roots.iter().enumerate() {
        write_branch(
            &ctx,
            &mut out,
            root,
            "",
            idx + 1 == roots.len(),
            true,
            &mut visited,
        );
    }
    if report.unattributed_event_count > 0 && !filtered {
        let _ = writeln!(
            out,
            "(unattributed events: {})",
            report.unattributed_event_count
        );
    }
    out
}

fn escape_dot_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

pub(crate) fn render_dot(report: &Report, events: &[&Event], filtered: bool) -> String {
    use std::fmt::Write as _;

    let included = included_processes(report, events, filtered);
    let mut out = String::from(
        "digraph vespdex {\n  rankdir=LR;\n  node [shape=box, fontname=\"monospace\"];\n",
    );
    for (guid, summary) in &report.processes {
        if !included.contains(guid) {
            continue;
        }
        let image = summary
            .image
            .as_deref()
            .unwrap_or("(no recorded process-start)");
        let total: usize = summary.counts.values().sum();
        let label = format!("{image}\\n{guid}\\n({total} events)");
        let _ = writeln!(
            out,
            "  \"{guid}\" [label=\"{}\"];",
            escape_dot_label(&label)
        );
        if let Some(parent) = &summary.parent_process_guid
            && included.contains(parent)
        {
            let _ = writeln!(out, "  \"{parent}\" -> \"{guid}\";");
        }
    }
    out.push_str("}\n");
    out
}

fn main() -> Result<()> {
    if std::env::args_os().len() == 1 && io::stdin().is_terminal() && io::stdout().is_terminal() {
        return terminal::run();
    }
    let args = Args::parse();
    if args.gui {
        #[cfg(windows)]
        return gui::run(args.capture, args.demo);
        #[cfg(not(windows))]
        anyhow::bail!("the desktop workspace is available on Windows");
    }
    if args.list_processes {
        let recording = args
            .capture
            .context("a Sysmon .xml file is required with --list-processes")?;
        ensure!(
            recording != Path::new("-"),
            "--list-processes requires a regular Sysmon .xml file path, not '-'"
        );
        ensure!(
            is_xml_path(&recording),
            "--list-processes supports Sysmon .xml files"
        );
        let xml = sysmon_xml::read_xml_file(&recording)?;
        let processes = sysmon_xml::list_processes(&xml)?;
        let encoded = encoded_report(&processes)?;
        return write_output(&encoded, args.output.as_ref());
    }

    let has_view_filter = args.kind.is_some()
        || args.process.is_some()
        || args.since.is_some()
        || args.until.is_some()
        || args.search.is_some();
    if has_view_filter {
        ensure!(
            args.format != CliFormat::Json,
            "--kind, --process, --since, --until, and --search require a non-json format so raw v1 JSON reports remain unfiltered"
        );
    }
    if args.compare.is_some() {
        ensure!(
            matches!(
                args.format,
                CliFormat::Json | CliFormat::Md | CliFormat::Summary
            ),
            "--compare supports --format json, md, or summary"
        );
    }
    let process_filter = args.process.as_deref().map(normalize_guid).transpose()?;
    let kind_filter = args.kind.map(EventKindArg::into_kind);
    let since_filter = args
        .since
        .as_deref()
        .map(|raw| parse_rfc3339_arg("--since", raw))
        .transpose()?;
    let until_filter = args
        .until
        .as_deref()
        .map(|raw| parse_rfc3339_arg("--until", raw))
        .transpose()?;
    if let (Some(since), Some(until)) = (since_filter, until_filter) {
        ensure!(
            since <= until,
            "--since timestamp must be <= --until timestamp"
        );
    }
    let search_filter = args
        .search
        .as_deref()
        .map(|raw| raw.trim().to_ascii_lowercase())
        .filter(|q| !q.is_empty());

    let report = if args.demo {
        demo_report()?
    } else {
        let recording = args.capture.context("a telemetry recording is required")?;
        let mut primary = if recording == Path::new("-") {
            ensure!(
                args.process_guid.is_none(),
                "--process-guid requires a Sysmon .xml file path, not '-'"
            );
            let bytes = read_bounded_stdin()?;
            read_recording_bytes(&bytes).context("unable to read recording from stdin")?
        } else if is_xml_path(&recording) {
            let guid = args
                .process_guid
                .as_deref()
                .context("--process-guid <GUID> is required when analyzing a Sysmon .xml capture (use --list-processes first to list candidates)")?;
            let xml = sysmon_xml::read_xml_file(&recording)?;
            let capture_json = sysmon_xml::convert_xml_to_capture_json(&xml, guid, &args.case_id)?;
            read_recording_bytes(capture_json.as_bytes())?
        } else {
            ensure!(
                args.process_guid.is_none(),
                "--process-guid requires a Sysmon .xml file"
            );
            read_recording(&recording).context("unable to read recording")?
        };
        for merge_path in &args.merge {
            let secondary =
                read_recording(merge_path).context("unable to read recording to merge")?;
            primary = merge_captures(primary, secondary)?;
        }
        analyze(primary)?
    };
    if args.validate {
        let bytes = encoded_report(&report)?;
        println!(
            "valid asphdex-behavior-report v{} case={} sha256={} events={} bytes={}",
            report.schema_version,
            report.case_id,
            report.sample_sha256,
            report.events.len(),
            bytes.len()
        );
        return Ok(());
    }
    if let Some(path) = args.compare {
        let other = analyze(read_recording(&path).context("unable to read comparison recording")?)?;
        return match args.format {
            CliFormat::Json => {
                let bytes = encoded_report(&comparison::Summary::new(&report, &other))?;
                write_output(&bytes, args.output.as_ref())
            }
            CliFormat::Md => {
                let md = comparison::render_markdown(&report, &other);
                write_output(md.as_bytes(), args.output.as_ref())
            }
            CliFormat::Summary => {
                let text = comparison::render_text_summary(&report, &other);
                write_output(text.as_bytes(), args.output.as_ref())
            }
            _ => unreachable!(),
        };
    }
    let filtered = kind_filter.is_some()
        || process_filter.is_some()
        || since_filter.is_some()
        || until_filter.is_some()
        || search_filter.is_some();
    let process_subtree = process_filter
        .as_deref()
        .filter(|_| args.subtree)
        .map(|guid| collect_process_subtree(&report, guid));
    let matching_events: Vec<&Event> = report
        .events
        .iter()
        .filter(|event| kind_filter.is_none_or(|kind| event.kind == kind))
        .filter(|event| match (&process_subtree, &process_filter) {
            (Some(tree), _) => event
                .process_guid
                .as_deref()
                .is_some_and(|guid| tree.contains(guid)),
            (None, Some(guid)) => event.process_guid.as_ref() == Some(guid),
            (None, None) => true,
        })
        .filter(|event| {
            if since_filter.is_none() && until_filter.is_none() {
                return true;
            }
            let Ok(ts) = OffsetDateTime::parse(&event.timestamp, &Rfc3339) else {
                return false;
            };
            since_filter.is_none_or(|since| ts >= since)
                && until_filter.is_none_or(|until| ts <= until)
        })
        .filter(|event| {
            let Some(needle) = search_filter.as_deref() else {
                return true;
            };
            let guid = event.process_guid.as_deref().unwrap_or_default();
            let parent = event.parent_process_guid.as_deref().unwrap_or_default();
            let image = report
                .processes
                .get(guid)
                .and_then(|summary| summary.image.as_deref())
                .unwrap_or_default();
            format!(
                "{} {} {guid} {parent} {image}",
                event.kind.key(),
                event.detail
            )
            .to_ascii_lowercase()
            .contains(needle)
        })
        .collect();
    match args.format {
        CliFormat::Json => {
            if let Some(destination) = args.output {
                save_report(&report, &destination)?;
            } else {
                io::stdout().lock().write_all(&encoded_report(&report)?)?;
            }
        }
        CliFormat::Jsonl => {
            let jsonl = render_jsonl(&matching_events)?;
            write_output(jsonl.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Csv => {
            let csv = csv_export::encode(&report, matching_events.into_iter());
            write_output(csv.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Summary => {
            let text = render_summary(&report, &matching_events, filtered, false);
            write_output(text.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Md => {
            let md = render_summary(&report, &matching_events, filtered, true);
            write_output(md.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Tree => {
            let tree = render_tree(&report, &matching_events, filtered);
            write_output(tree.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Dot => {
            let dot = render_dot(&report, &matching_events, filtered);
            write_output(dot.as_bytes(), args.output.as_ref())?;
        }
        CliFormat::Stats => {
            let stats = render_stats(&report, &matching_events, filtered);
            write_output(stats.as_bytes(), args.output.as_ref())?;
        }
    }
    Ok(())
}
