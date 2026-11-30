use std::{
    fs,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn capture() -> Value {
    serde_json::from_str(include_str!("../examples/capture.json")).unwrap()
}

fn run(bytes: &[u8]) -> Output {
    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join("capture.json");
    fs::write(&path, bytes).unwrap();
    Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&path)
        .output()
        .unwrap()
}

fn assert_rejected(input: &Value, message: &str) {
    let output = run(&serde_json::to_vec(input).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn reports_the_sorted_timeline_and_process_relationships() {
    let output = run(include_bytes!("../examples/capture.json"));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["kind"], "asphdex-behavior-report");
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["tool"], "vespdex");
    assert_eq!(
        report["counts"],
        json!({"process-start": 2, "dns-query": 1, "file-write": 1})
    );
    let events = report["events"].as_array().unwrap();
    assert_eq!(events[0]["detail"], "demo.exe");
    assert_eq!(events[1]["detail"], "demo-worker.exe");
    assert_eq!(events[2]["detail"], "demo-output.txt");
    assert_eq!(events[3]["detail"], "example.org");
    assert_eq!(
        report["processes"]["22222222-2222-2222-2222-222222222222"]["parentProcessGuid"],
        "11111111-1111-1111-1111-111111111111"
    );
}

#[test]
fn compares_the_documented_review_examples() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let output = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(examples.join("review-baseline.json"))
        .arg("--compare")
        .arg(examples.join("review-followup.json"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let comparison: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(comparison["sampleIdentity"], "same");
    assert_eq!(
        comparison["totalEvents"],
        json!({"base": 7, "other": 6, "delta": -1})
    );
    assert_eq!(comparison["eventCounts"]["file-write"]["delta"], 1);
    assert_eq!(comparison["eventCounts"]["dns-query"]["delta"], -1);
    assert_eq!(comparison["eventCounts"]["network-connection"]["delta"], -1);
    assert_eq!(
        comparison["unattributedEvents"],
        json!({"base": 1, "other": 1, "delta": 0})
    );
}

#[test]
fn builtin_demo_matches_the_documented_sample_without_opening_a_capture_file() {
    let workspace = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .current_dir(workspace.path())
        .arg("--demo")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        result.stdout,
        run(include_bytes!("../examples/capture.json")).stdout
    );
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
fn reopens_saved_reports_and_rebuilds_derived_fields() {
    let original = run(include_bytes!("../examples/capture.json"));
    assert!(original.status.success());
    let reopened = run(&original.stdout);
    assert!(reopened.status.success(), "{:?}", reopened.stderr);
    assert_eq!(reopened.stdout, original.stdout);

    let mut report: Value = serde_json::from_slice(&original.stdout).unwrap();
    report["counts"] = json!({"file-write": 99});
    report["processes"] = json!({});
    report["coverage"] = json!({"completeness": "complete"});
    report["unattributedEventCount"] = json!(99);
    report["futureField"] = json!({"note": "additive report metadata"});
    let rebuilt = run(&serde_json::to_vec(&report).unwrap());
    assert!(rebuilt.status.success(), "{:?}", rebuilt.stderr);
    assert_eq!(rebuilt.stdout, original.stdout);
}

#[test]
fn report_import_keeps_validation_and_capture_format_boundaries() {
    let original = run(include_bytes!("../examples/capture.json"));
    assert!(original.status.success());
    let mut report: Value = serde_json::from_slice(&original.stdout).unwrap();
    report["kind"] = json!("unrelated-report");
    assert_rejected(&report, "unsupported behavior report kind");

    report["kind"] = json!("asphdex-behavior-report");
    report["schemaVersion"] = json!(2);
    assert_rejected(&report, "unsupported capture schema version");

    report["schemaVersion"] = json!(1);
    report["events"][0]["timestamp"] = json!("not a timestamp");
    assert_rejected(&report, "invalid RFC 3339 timestamp");

    report["events"] = json!(false);
    assert_rejected(&report, "invalid behavior report JSON");

    let mut raw_capture = capture();
    raw_capture["futureField"] = json!(true);
    assert_rejected(&raw_capture, "unknown field");
}

#[test]
fn compares_a_capture_to_a_saved_report_and_preserves_the_output_file() {
    let folder = tempfile::tempdir().unwrap();
    let base_path = folder.path().join("base.json");
    let other_path = folder.path().join("other.json");
    let destination = folder.path().join("comparison.json");
    let mut base = capture();
    base["sampleSha256"] = json!("1".repeat(64));
    fs::write(&base_path, serde_json::to_vec(&base).unwrap()).unwrap();
    base["caseId"] = json!("comparison-other");
    base["events"]
        .as_array_mut()
        .unwrap()
        .retain(|event| event["kind"] != "dns-query");
    let other = run(&serde_json::to_vec(&base).unwrap());
    assert!(other.status.success());
    fs::write(&other_path, other.stdout).unwrap();

    let compare = || {
        Command::new(env!("CARGO_BIN_EXE_vespdex"))
            .arg(&base_path)
            .arg("--compare")
            .arg(&other_path)
            .arg("--output")
            .arg(&destination)
            .output()
            .unwrap()
    };
    let result = compare();
    assert!(result.status.success(), "{:?}", result.stderr);
    assert!(result.stdout.is_empty());
    let bytes = fs::read(&destination).unwrap();
    let summary: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(summary["kind"], "vespdex-behavior-comparison");
    assert_eq!(summary["sampleIdentity"], "same");
    assert_eq!(
        summary["totalEvents"],
        json!({"base":4,"other":3,"delta":-1})
    );
    assert_eq!(
        summary["eventCounts"]["dns-query"],
        json!({"base":1,"other":0,"delta":-1})
    );
    assert!(!compare().status.success());
    assert_eq!(fs::read(destination).unwrap(), bytes);
}

#[test]
fn uses_absolute_time_and_preserves_events_without_a_process() {
    let mut input = capture();
    input["events"] = json!([
        {"timestamp": "2026-11-21T12:00:00+02:00", "kind": "dns-query", "detail": "second.example"},
        {"timestamp": "2026-11-21T09:59:59Z", "kind": "dns-query", "detail": "first.example"}
    ]);
    let output = run(&serde_json::to_vec(&input).unwrap());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["unattributedEventCount"], 2);
    assert_eq!(report["events"][0]["detail"], "first.example");
    assert_eq!(report["processes"], json!({}));
}

#[test]
fn rejects_events_outside_the_recorded_window() {
    let mut input = capture();
    input["captureWindow"] =
        json!({"start": "2026-11-21T10:00:00Z", "end": "2026-11-21T10:00:01Z"});
    assert_rejected(&input, "outside the capture window");
}

#[test]
fn coverage_distinguishes_unseen_events_from_unknown_collection_completeness() {
    let mut input = capture();
    input["events"] = json!([
        {
            "timestamp": "2026-11-21T10:00:00Z", "kind": "process-start", "detail": "demo.exe",
            "processGuid": "11111111-1111-1111-1111-111111111111",
            "parentProcessGuid": "22222222-2222-2222-2222-222222222222"
        },
        {
            "timestamp": "2026-11-21T10:00:01Z", "kind": "file-write", "detail": "marker.txt",
            "processGuid": "33333333-3333-3333-3333-333333333333"
        }
    ]);
    let output = run(&serde_json::to_vec(&input).unwrap());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["counts"],
        json!({"process-start": 1, "file-write": 1})
    );
    assert_eq!(
        report["coverage"],
        json!({
            "completeness": "unknown",
            "observedKindCounts": {
                "process-start": 1, "file-write": 1, "registry-write": 0, "network-connection": 0, "dns-query": 0
            },
            "processesWithoutStart": 1,
            "processesWithUnseenParent": 1
        })
    );
}

#[test]
fn rejects_cycles_in_the_process_tree() {
    let mut input = capture();
    input["events"][1]["parentProcessGuid"] = json!("22222222-2222-2222-2222-222222222222");
    assert_rejected(&input, "cycle in recorded process ancestry");
}

#[test]
fn refuses_unsupported_versions_and_malformed_metadata() {
    let mut input = capture();
    input["schemaVersion"] = json!(2);
    assert_rejected(&input, "unsupported capture schema version");
    input["schemaVersion"] = json!(1);
    input["sampleSha256"] = json!("incorrect");
    assert_rejected(&input, "invalid sample SHA-256");
    input = capture();
    input["events"][0]["detail"] = json!("line\nline");
    assert_rejected(&input, "invalid detail");
}

#[test]
fn enforces_the_capture_byte_and_event_limits() {
    let output = run(&vec![b' '; 4 * 1024 * 1024 + 1]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("capture exceeds 4 MiB"));
    let mut input = capture();
    input["events"] = json!(vec![input["events"][0].clone(); 2001]);
    assert_rejected(&input, "too many events");
}

#[test]
fn concurrent_exports_never_replace_another_report_or_leave_staging_files() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = workspace.path().join("capture.json");
    let report = workspace.path().join("report.json");
    fs::write(&capture, include_bytes!("../examples/capture.json")).unwrap();

    let export = || {
        Command::new(env!("CARGO_BIN_EXE_vespdex"))
            .arg(&capture)
            .arg("--output")
            .arg(&report)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let first = export();
    let second = export();
    let a = first.wait_with_output().unwrap();
    let b = second.wait_with_output().unwrap();
    assert_ne!(a.status.success(), b.status.success());
    assert!(a.stdout.is_empty() && b.stdout.is_empty());
    let saved = fs::read(&report).unwrap();
    let value: Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(value["events"].as_array().unwrap().len(), 4);

    let replacement = export().wait_with_output().unwrap();
    assert!(!replacement.status.success());
    assert_eq!(fs::read(&report).unwrap(), saved);
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 2);
}

#[test]
fn invalid_capture_does_not_create_an_output_file() {
    let workspace = tempfile::tempdir().unwrap();
    let capture = workspace.path().join("capture.json");
    let report = workspace.path().join("report.json");
    fs::write(&capture, b"{}").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture)
        .arg("-o")
        .arg(&report)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!report.exists());
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 1);
}

#[test]
fn validates_captures_and_reports_without_writing_report_json() {
    let workspace = tempfile::tempdir().unwrap();
    let capture_path = workspace.path().join("capture.json");
    let report_path = workspace.path().join("report.json");
    let invalid_path = workspace.path().join("invalid.json");
    fs::write(&capture_path, include_bytes!("../examples/capture.json")).unwrap();
    fs::write(&invalid_path, b"{}").unwrap();

    let validated = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg("--validate")
        .arg(&capture_path)
        .output()
        .unwrap();
    assert!(
        validated.status.success(),
        "{}",
        String::from_utf8_lossy(&validated.stderr)
    );
    let stdout = String::from_utf8_lossy(&validated.stdout);
    assert!(stdout.contains("valid asphdex-behavior-report v1"));
    assert!(stdout.contains("events=4"));

    let exported = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .arg("-o")
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(exported.status.success());

    let reopened = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg("--validate")
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(reopened.status.success());

    let rejected = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg("--validate")
        .arg(&invalid_path)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
}

#[test]
fn processes_kinedex_style_multiprocess_and_unattributed_telemetry() {
    let input = json!({
        "schemaVersion": 1,
        "caseId": "kinedex-ec-001",
        "sampleSha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "source": "kinedex-dry-run",
        "events": [
            {
                "timestamp": "2026-11-29T10:00:01Z",
                "kind": "process-start",
                "detail": "C:\\Sandbox\\dropper.exe",
                "processGuid": "{11111111-1111-1111-1111-111111111111}"
            },
            {
                "timestamp": "2026-11-29T10:00:02Z",
                "kind": "process-start",
                "detail": "C:\\Windows\\System32\\cmd.exe",
                "processGuid": "{22222222-2222-2222-2222-222222222222}",
                "parentProcessGuid": "{11111111-1111-1111-1111-111111111111}"
            },
            {
                "timestamp": "2026-11-29T10:00:03Z",
                "kind": "registry-write",
                "detail": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
                "processGuid": "{22222222-2222-2222-2222-222222222222}"
            },
            {
                "timestamp": "2026-11-29T10:00:04Z",
                "kind": "dns-query",
                "detail": "c2.invalid"
            }
        ]
    });

    let first = run(&serde_json::to_vec(&input).unwrap());
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let parsed: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(parsed["sampleSha256"], "a".repeat(64));
    assert_eq!(parsed["unattributedEventCount"], 1);
    assert_eq!(parsed["coverage"]["processesWithoutStart"], 0);
    assert_eq!(parsed["coverage"]["processesWithUnseenParent"], 0);
    assert_eq!(
        parsed["processes"]["22222222-2222-2222-2222-222222222222"]["parentProcessGuid"],
        "11111111-1111-1111-1111-111111111111"
    );

    let reopened = run(&first.stdout);
    assert!(reopened.status.success());
    assert_eq!(reopened.stdout, first.stdout);
}

#[test]
fn exports_csv_summary_markdown_with_kind_and_process_filters() {
    let workspace = tempfile::tempdir().unwrap();
    let capture_path = workspace.path().join("capture.json");
    let csv_path = workspace.path().join("filtered.csv");
    fs::write(&capture_path, include_bytes!("../examples/capture.json")).unwrap();

    // Reject filters on raw v1 JSON so filtered subsets are not confused with complete reports.
    let bad = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .args(["--kind", "dns-query"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    let csv_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .args([
            "--format",
            "csv",
            "--kind",
            "file-write",
            "--process",
            "22222222-2222-2222-2222-222222222222",
            "--output",
        ])
        .arg(&csv_path)
        .output()
        .unwrap();
    assert!(
        csv_run.status.success(),
        "{}",
        String::from_utf8_lossy(&csv_run.stderr)
    );
    let csv_body = fs::read_to_string(&csv_path).unwrap();
    assert_eq!(csv_body.lines().count(), 2);
    assert!(csv_body.contains("demo-output.txt"));
    assert!(!csv_body.contains("example.org"));

    let summary_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .args(["--format", "summary", "--kind", "dns-query"])
        .output()
        .unwrap();
    assert!(summary_run.status.success());
    let summary_out = String::from_utf8_lossy(&summary_run.stdout);
    assert!(summary_out.contains("events=1/4"));
    assert!(summary_out.contains("example.org"));

    let md_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .args(["--demo", "--format", "md"])
        .output()
        .unwrap();
    assert!(md_run.status.success());
    let md_out = String::from_utf8_lossy(&md_run.stdout);
    assert!(md_out.contains("# VespDex Behavior Summary"));
    assert!(md_out.contains("Observed Kind Counts"));

    // Verify comparison output includes processDeltas when comparing different recordings.
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let diff = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .arg("--compare")
        .arg(examples.join("review-followup.json"))
        .output()
        .unwrap();
    assert!(diff.status.success());
    let diff_json: Value = serde_json::from_slice(&diff.stdout).unwrap();
    assert!(diff_json["processDeltas"].is_array());
    assert!(!diff_json["processDeltas"].as_array().unwrap().is_empty());
}

#[test]
fn supports_stdin_tree_dot_window_search_and_sysmon_xml() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg("-")
        .args(["--format", "tree"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(include_bytes!("../examples/capture.json"))
        .unwrap();
    let tree_out = child.wait_with_output().unwrap();
    assert!(
        tree_out.status.success(),
        "{}",
        String::from_utf8_lossy(&tree_out.stderr)
    );
    let tree_text = String::from_utf8_lossy(&tree_out.stdout);
    assert!(tree_text.contains("VespDex Process Tree"));
    assert!(tree_text.contains("└── ") || tree_text.contains("├── "));

    let dot_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .args(["--demo", "--format", "dot"])
        .output()
        .unwrap();
    assert!(dot_run.status.success());
    let dot_text = String::from_utf8_lossy(&dot_run.stdout);
    assert!(dot_text.contains("digraph vespdex {"));
    assert!(dot_text.contains("->"));

    // Reject new filters on --format json too.
    let bad_since = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .args(["--demo", "--since", "2026-01-01T00:00:00Z"])
        .output()
        .unwrap();
    assert!(!bad_since.status.success());

    let bad_search = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .args(["--demo", "--search", "example.org"])
        .output()
        .unwrap();
    assert!(!bad_search.status.success());

    // Valid --search and --since/--until window filtering in summary mode.
    let workspace = tempfile::tempdir().unwrap();
    let capture_path = workspace.path().join("capture.json");
    fs::write(&capture_path, include_bytes!("../examples/capture.json")).unwrap();
    let search_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .args(["--format", "summary", "--search", "example.org"])
        .output()
        .unwrap();
    assert!(search_run.status.success());
    let search_out = String::from_utf8_lossy(&search_run.stdout);
    assert!(search_out.contains("events=1/4"));
    assert!(search_out.contains("example.org"));

    let window_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&capture_path)
        .args([
            "--format",
            "summary",
            "--since",
            "2026-11-21T10:00:00.5Z",
            "--until",
            "2026-11-21T10:00:01Z",
        ])
        .output()
        .unwrap();
    assert!(window_run.status.success());
    let window_out = String::from_utf8_lossy(&window_run.stdout);
    assert!(window_out.contains("events=2/4"));

    // Sysmon XML list-processes + tree conversion.
    let xml_path = workspace.path().join("sysmon.xml");
    fs::write(
        &xml_path,
        r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-29T10:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Sample\dropper.exe</Data>
      <Data Name="Hashes">SHA256=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>22</EventID><TimeCreated SystemTime="2026-11-29T10:00:01Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
      <Data Name="QueryName">c2.sysmon.invalid</Data>
    </EventData>
  </Event>
</Events>"#,
    )
    .unwrap();

    let list_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&xml_path)
        .arg("--list-processes")
        .output()
        .unwrap();
    assert!(
        list_run.status.success(),
        "{}",
        String::from_utf8_lossy(&list_run.stderr)
    );
    let listed: Value = serde_json::from_slice(&list_run.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["guid"], "11111111-1111-1111-1111-111111111111");

    let convert_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&xml_path)
        .args([
            "--process-guid",
            "{11111111-1111-1111-1111-111111111111}",
            "--case-id",
            "xml-cli",
        ])
        .output()
        .unwrap();
    assert!(
        convert_run.status.success(),
        "{}",
        String::from_utf8_lossy(&convert_run.stderr)
    );
    let report: Value = serde_json::from_slice(&convert_run.stdout).unwrap();
    assert_eq!(report["kind"], "asphdex-behavior-report");
    assert_eq!(report["caseId"], "xml-cli");
    assert_eq!(report["sampleSha256"], "c".repeat(64));
    assert_eq!(report["counts"]["dns-query"], 1);
}

#[test]
fn converts_sysmon_xml_extended_events_5_7_17_18_and_renders_tree_dot() {
    let workspace = tempfile::tempdir().unwrap();
    let xml_path = workspace.path().join("extended.xml");
    fs::write(
        &xml_path,
        r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T10:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddddddd-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Sample\loader.exe</Data>
      <Data Name="Hashes">SHA256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>7</EventID><TimeCreated SystemTime="2026-11-30T10:00:01Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddddddd-1111-1111-1111-111111111111}</Data>
      <Data Name="ImageLoaded">C:\Users\Public\inject.dll</Data>
      <Data Name="Signed">false</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>18</EventID><TimeCreated SystemTime="2026-11-30T10:00:02Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddddddd-1111-1111-1111-111111111111}</Data>
      <Data Name="PipeName">\evil_c2_pipe</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>5</EventID><TimeCreated SystemTime="2026-11-30T10:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddddddd-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Sample\loader.exe</Data>
      <Data Name="ProcessId">7777</Data>
    </EventData>
  </Event>
</Events>"#,
    )
    .unwrap();

    let tree_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&xml_path)
        .args([
            "--process-guid",
            "dddddddd-1111-1111-1111-111111111111",
            "--case-id",
            "xml-ext-tree",
            "--format",
            "tree",
        ])
        .output()
        .unwrap();
    assert!(
        tree_run.status.success(),
        "{}",
        String::from_utf8_lossy(&tree_run.stderr)
    );
    let tree = String::from_utf8_lossy(&tree_run.stdout);
    assert!(tree.contains("events=4"));
    assert!(tree.contains(r"C:\Sample\loader.exe"));

    let dot_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&xml_path)
        .args([
            "--process-guid",
            "dddddddd-1111-1111-1111-111111111111",
            "--format",
            "dot",
        ])
        .output()
        .unwrap();
    assert!(dot_run.status.success());
    let dot = String::from_utf8_lossy(&dot_run.stdout);
    assert!(dot.contains("digraph vespdex {"));

    let out_report = workspace.path().join("behavior.json");
    let json_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&xml_path)
        .args([
            "--process-guid",
            "dddddddd-1111-1111-1111-111111111111",
            "--output",
        ])
        .arg(&out_report)
        .output()
        .unwrap();
    assert!(json_run.status.success());

    let validate_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&out_report)
        .arg("--validate")
        .output()
        .unwrap();
    assert!(
        validate_run.status.success(),
        "{}",
        String::from_utf8_lossy(&validate_run.stderr)
    );
}

#[test]
fn process_subtree_filter_includes_descendant_events() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let direct = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(examples.join("capture.json"))
        .args([
            "--process",
            "11111111-1111-1111-1111-111111111111",
            "--format",
            "jsonl",
        ])
        .output()
        .unwrap();
    assert!(direct.status.success());
    let direct_lines: Vec<&str> = std::str::from_utf8(&direct.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(direct_lines.len(), 1);

    let subtree = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(examples.join("capture.json"))
        .args([
            "--process",
            "11111111-1111-1111-1111-111111111111",
            "--subtree",
            "--format",
            "jsonl",
        ])
        .output()
        .unwrap();
    assert!(
        subtree.status.success(),
        "{}",
        String::from_utf8_lossy(&subtree.stderr)
    );
    let subtree_lines: Vec<&str> = std::str::from_utf8(&subtree.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(subtree_lines.len(), 4);
    assert!(subtree_lines.iter().any(|l| l.contains("demo-worker.exe")));
    assert!(subtree_lines.iter().any(|l| l.contains("example.org")));

    let cmp_md = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(examples.join("review-baseline.json"))
        .arg("--compare")
        .arg(examples.join("review-followup.json"))
        .args(["--format", "md"])
        .output()
        .unwrap();
    assert!(
        cmp_md.status.success(),
        "{}",
        String::from_utf8_lossy(&cmp_md.stderr)
    );
    let md_str = String::from_utf8_lossy(&cmp_md.stdout);
    assert!(md_str.contains("# VespDex Telemetry Comparison"));
    assert!(md_str.contains("Neutral telemetry comparison; provides no malware verdict."));
}

#[test]
fn merges_two_captures_chronologically_and_deduplicates_process_starts() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let workspace = tempfile::tempdir().unwrap();
    let merged_path = workspace.path().join("merged.json");

    let merge_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(examples.join("review-baseline.json"))
        .arg("--merge")
        .arg(examples.join("review-followup.json"))
        .arg("--output")
        .arg(&merged_path)
        .output()
        .unwrap();
    assert!(
        merge_run.status.success(),
        "{}",
        String::from_utf8_lossy(&merge_run.stderr)
    );

    let report: Value = serde_json::from_str(&fs::read_to_string(&merged_path).unwrap()).unwrap();
    assert_eq!(report["kind"], "asphdex-behavior-report");
    let events = report["events"].as_array().unwrap();
    assert!(!events.is_empty());
    // Must sort events chronologically and remain valid under --validate
    for pair in events.windows(2) {
        assert!(pair[0]["timestamp"].as_str().unwrap() <= pair[1]["timestamp"].as_str().unwrap());
    }

    let validate_run = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&merged_path)
        .arg("--validate")
        .output()
        .unwrap();
    assert!(
        validate_run.status.success(),
        "{}",
        String::from_utf8_lossy(&validate_run.stderr)
    );

    // Merging unrelated non-zero SHA-256 hashes must fail rather than mixing samples silently
    let sample_a = workspace.path().join("sample-a.json");
    let sample_b = workspace.path().join("sample-b.json");
    fs::write(
        &sample_a,
        format!(
            r#"{{"schemaVersion":1,"caseId":"a","sampleSha256":"{}","source":"sysmon","events":[]}}"#,
            "a".repeat(64)
        ),
    )
    .unwrap();
    fs::write(
        &sample_b,
        format!(
            r#"{{"schemaVersion":1,"caseId":"b","sampleSha256":"{}","source":"sysmon","events":[]}}"#,
            "e".repeat(64)
        ),
    )
    .unwrap();
    let mismatch = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&sample_a)
        .arg("--merge")
        .arg(&sample_b)
        .output()
        .unwrap();
    assert!(!mismatch.status.success());

    // Multi-file merge (--merge b --merge c) combines all three recordings chronologically.
    let sample_c = workspace.path().join("sample-c.json");
    fs::write(
        &sample_c,
        format!(
            r#"{{"schemaVersion":1,"caseId":"c","sampleSha256":"{}","source":"sinkhole","events":[{{"timestamp":"2026-11-30T10:05:00Z","kind":"dns-query","detail":"c3.invalid"}}]}}"#,
            "a".repeat(64)
        ),
    )
    .unwrap();
    let multi = Command::new(env!("CARGO_BIN_EXE_vespdex"))
        .arg(&sample_a)
        .arg("--merge")
        .arg(&sample_a)
        .arg("--merge")
        .arg(&sample_c)
        .output()
        .unwrap();
    assert!(
        multi.status.success(),
        "{}",
        String::from_utf8_lossy(&multi.stderr)
    );
    let multi_report: Value = serde_json::from_slice(&multi.stdout).unwrap();
    assert_eq!(multi_report["events"].as_array().unwrap().len(), 1);
    assert_eq!(multi_report["events"][0]["detail"], "c3.invalid");
}
