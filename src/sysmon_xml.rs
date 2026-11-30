use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::File,
    io::Read,
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::json;

use crate::{MAX_DETAIL, MAX_EVENTS, normalize_guid};

pub const MAX_XML_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RAW_EVENTS: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SysmonProcess {
    pub guid: String,
    pub image: String,
    pub sha256: String,
    pub timestamp: String,
}

#[derive(Debug, Clone)]
struct ParsedSysmonEvent {
    id: u16,
    timestamp: String,
    process_guid: Option<String>,
    parent_process_guid: Option<String>,
    fields: BTreeMap<String, String>,
}

pub fn read_xml_file(path: &Path) -> Result<String> {
    let meta = path
        .metadata()
        .context("unable to inspect Sysmon XML file")?;
    ensure!(meta.is_file(), "Sysmon XML path must be a regular file");
    ensure!(meta.len() <= MAX_XML_BYTES, "Sysmon XML exceeds 32 MiB");
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_XML_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_XML_BYTES,
        "Sysmon XML exceeds 32 MiB"
    );
    String::from_utf8(bytes).context("Sysmon XML must be valid UTF-8")
}

pub fn list_processes(xml: &str) -> Result<Vec<SysmonProcess>> {
    let events = parse_sysmon_events(xml)?;
    let mut processes = Vec::new();
    let mut seen = HashSet::new();
    for event in events {
        if event.id != 1 {
            continue;
        }
        let Some(sha256) = extract_sha256(event.fields.get("Hashes").map(String::as_str)) else {
            continue;
        };
        let Some(image) = event
            .fields
            .get("Image")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        if image.len() > MAX_DETAIL || image.chars().any(char::is_control) {
            continue;
        }
        if let Some(guid) = event.process_guid.clone()
            && seen.insert(guid.clone())
        {
            processes.push(SysmonProcess {
                guid,
                image: image.to_owned(),
                sha256,
                timestamp: event.timestamp,
            });
        }
    }
    ensure!(
        !processes.is_empty(),
        "no valid Sysmon Event ID 1 process starts found in XML"
    );
    Ok(processes)
}

pub fn convert_xml_to_capture_json(xml: &str, process_guid: &str, case_id: &str) -> Result<String> {
    ensure!(
        !case_id.is_empty()
            && case_id.len() <= 64
            && case_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid caseId (must be 1..64 ASCII alphanumeric, '_' or '-' characters)"
    );
    let root = normalize_guid(process_guid)?;
    let events = parse_sysmon_events(xml)?;

    let mut starts: HashMap<String, &ParsedSysmonEvent> = HashMap::new();
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for event in &events {
        if event.id == 1
            && let Some(guid) = &event.process_guid
        {
            if starts.contains_key(guid) {
                bail!("duplicate process start GUID in Sysmon XML capture: {guid}");
            }
            starts.insert(guid.clone(), event);
            if let Some(parent) = &event.parent_process_guid {
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(guid.clone());
            }
        }
    }

    let root_start = starts
        .get(&root)
        .context("selected process GUID was not found in a Sysmon Event ID 1 process start")?;
    let sha256 = extract_sha256(root_start.fields.get("Hashes").map(String::as_str))
        .context("selected Sysmon Event ID 1 record does not contain a unique SHA256 hash")?;

    let mut selected_guids = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.clone());
    while let Some(guid) = queue.pop_front() {
        if !selected_guids.insert(guid.clone()) {
            continue;
        }
        if let Some(kids) = children.get(&guid) {
            for kid in kids {
                queue.push_back(kid.clone());
            }
        }
    }

    let mut timeline = Vec::new();
    for event in &events {
        let include = match &event.process_guid {
            Some(guid) => selected_guids.contains(guid),
            None => event.timestamp >= root_start.timestamp,
        };
        if !include {
            continue;
        }
        let (kind, detail) = match map_event_kind_and_detail(event)? {
            Some(pair) => pair,
            None => continue,
        };
        let mut entry = json!({
            "timestamp": event.timestamp,
            "kind": kind,
            "detail": detail,
        });
        if let Some(map) = entry.as_object_mut() {
            // VespDex allows at most one `process-start` event per `processGuid`,
            // so ProcessTerminate (5), ImageLoaded (7), CreateRemoteThread (8),
            // ProcessAccess (10), and ProcessTampering (25) record the GUID in detail instead.
            if !matches!(event.id, 5 | 7 | 8 | 10 | 25)
                && let Some(guid) = &event.process_guid
            {
                map.insert("processGuid".to_owned(), json!(guid));
            }
            if event.id == 1
                && let Some(parent) = &event.parent_process_guid
            {
                map.insert("parentProcessGuid".to_owned(), json!(parent));
            }
        }
        timeline.push(entry);
    }

    ensure!(
        !timeline.is_empty(),
        "no supported events matched the selected process tree"
    );
    ensure!(
        timeline.len() <= MAX_EVENTS,
        "selected process tree exceeds 2,000 events"
    );

    let capture = json!({
        "schemaVersion": 1,
        "caseId": case_id,
        "sampleSha256": sha256,
        "source": format!("sysmon-xml:{{{root}}}"),
        "events": timeline,
    });
    let encoded = serde_json::to_string(&capture)?;
    ensure!(
        encoded.len() as u64 <= crate::MAX_BYTES,
        "converted Sysmon capture exceeds 4 MiB"
    );
    Ok(encoded)
}

fn map_event_kind_and_detail(event: &ParsedSysmonEvent) -> Result<Option<(&'static str, String)>> {
    let raw = match event.id {
        1 => {
            let image = event.fields.get("Image").cloned().unwrap_or_default();
            let mut detail = image;
            if let Some(cmd) = event
                .fields
                .get("CommandLine")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != detail.trim())
            {
                detail.push_str(&format!(" | cmd={cmd}"));
            }
            if let Some(rule) = event
                .fields
                .get("RuleName")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-")
            {
                detail.push_str(&format!(" [rule={rule}]"));
            }
            ("process-start", detail)
        }
        2 => {
            let target = event
                .fields
                .get("TargetFilename")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if target.is_empty() {
                ("file-write", String::new())
            } else {
                let mut detail = format!("timestomp: {target}");
                if let Some(created) = event
                    .fields
                    .get("CreationUtcTime")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" creation={created}"));
                }
                if let Some(prev) = event
                    .fields
                    .get("PreviousCreationUtcTime")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" prev={prev}"));
                }
                ("file-write", detail)
            }
        }
        3 => {
            let ip = event
                .fields
                .get("DestinationIp")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            let host = event
                .fields
                .get("DestinationHostname")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            let mut dest = match (ip.is_empty(), host.is_empty()) {
                (false, false) => format!("{ip} {host}"),
                (false, true) => ip.to_owned(),
                (true, false) => host.to_owned(),
                (true, true) => String::new(),
            };
            if let Some(port) = event
                .fields
                .get("DestinationPort")
                .and_then(|raw| raw.trim().parse::<u16>().ok())
            {
                if !dest.is_empty() {
                    dest.push(' ');
                }
                dest.push_str(&format!("port={port}"));
            }
            ("network-connection", dest)
        }
        4 => {
            let state = event
                .fields
                .get("State")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Changed");
            let mut detail = format!("sysmon-state: state={state}");
            if let Some(ver) = event
                .fields
                .get("Version")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" version={ver}"));
            }
            ("registry-write", detail)
        }
        11 => (
            "file-write",
            event
                .fields
                .get("TargetFilename")
                .cloned()
                .unwrap_or_default(),
        ),
        12..=14 => (
            "registry-write",
            event
                .fields
                .get("TargetObject")
                .cloned()
                .unwrap_or_default(),
        ),
        5 => {
            let image = event
                .fields
                .get("Image")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let guid = event.process_guid.as_deref().unwrap_or("-");
            let mut detail = format!("process-stop: {image} guid={guid}");
            if let Some(pid) = event
                .fields
                .get("ProcessId")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" pid={pid}"));
            }
            ("process-start", detail)
        }
        6 => {
            let img = event
                .fields
                .get("ImageLoaded")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if img.is_empty() {
                ("file-write", String::new())
            } else {
                let mut detail = format!("driver-load: {img}");
                if let Some(signed) = event
                    .fields
                    .get("Signed")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" signed={signed}"));
                }
                if let Some(status) = event
                    .fields
                    .get("SignatureStatus")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" status={status}"));
                }
                ("file-write", detail)
            }
        }
        7 => {
            let img = event
                .fields
                .get("ImageLoaded")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if img.is_empty() {
                ("process-start", String::new())
            } else {
                let guid = event.process_guid.as_deref().unwrap_or("-");
                let mut detail = format!("image-load: {img} guid={guid}");
                if let Some(signed) = event
                    .fields
                    .get("Signed")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" signed={signed}"));
                }
                ("process-start", detail)
            }
        }
        8 => {
            let target = event
                .fields
                .get("TargetImage")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let src_guid = event.process_guid.as_deref().unwrap_or("-");
            let mut detail = format!("remote-thread: src={src_guid} target={target}");
            if let Some(tguid) = event
                .fields
                .get("TargetProcessGuid")
                .and_then(|raw| normalize_guid(raw).ok())
            {
                detail.push_str(&format!(" tgt_guid={tguid}"));
            }
            if let Some(addr) = event
                .fields
                .get("StartAddress")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" addr={addr}"));
            }
            if let Some(start_fn) = event
                .fields
                .get("StartFunction")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" fn={start_fn}"));
            }
            ("process-start", detail)
        }
        9 => {
            let device = event
                .fields
                .get("Device")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("");
            if device.is_empty() {
                ("file-write", String::new())
            } else {
                let guid = event.process_guid.as_deref().unwrap_or("-");
                (
                    "file-write",
                    format!("raw-access-read: {device} guid={guid}"),
                )
            }
        }
        10 => {
            let target = event
                .fields
                .get("TargetImage")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let src_guid = event.process_guid.as_deref().unwrap_or("-");
            let mut detail = format!("process-access: src={src_guid} target={target}");
            if let Some(access) = event
                .fields
                .get("GrantedAccess")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" access={access}"));
            }
            if let Some(tguid) = event
                .fields
                .get("TargetProcessGuid")
                .and_then(|raw| normalize_guid(raw).ok())
            {
                detail.push_str(&format!(" tgt_guid={tguid}"));
            }
            ("process-start", detail)
        }
        15 => {
            let target = event
                .fields
                .get("TargetFilename")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if target.is_empty() {
                ("file-write", String::new())
            } else {
                let mut detail = format!("ads-stream: {target}");
                if let Some(rule) = event
                    .fields
                    .get("RuleName")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "-")
                {
                    detail.push_str(&format!(" [rule={rule}]"));
                }
                ("file-write", detail)
            }
        }
        16 => {
            let state = event
                .fields
                .get("State")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Changed");
            let mut detail = format!("sysmon-config: state={state}");
            if let Some(ver) = event
                .fields
                .get("SchemaVersion")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail.push_str(&format!(" schema={ver}"));
            }
            ("registry-write", detail)
        }
        17 | 18 => {
            let pipe = event
                .fields
                .get("PipeName")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if pipe.is_empty() {
                ("file-write", String::new())
            } else {
                ("file-write", format!("named-pipe: {pipe}"))
            }
        }
        19..=21 => {
            let op = event
                .fields
                .get("Operation")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("WmiEvent");
            let mut detail = format!("wmi-event: id={} op={op}", event.id);
            for key in ["Name", "Destination", "Filter", "Consumer", "Query"] {
                if let Some(val) = event
                    .fields
                    .get(key)
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" {key}={val}"));
                }
            }
            ("registry-write", detail)
        }
        22 => (
            "dns-query",
            event.fields.get("QueryName").cloned().unwrap_or_default(),
        ),
        24 => {
            let session = event
                .fields
                .get("Session")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("-");
            let client = event
                .fields
                .get("ClientInfo")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            (
                "file-write",
                format!("clipboard: session={session} client={client}"),
            )
        }
        23 | 26 => {
            let target = event
                .fields
                .get("TargetFilename")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if target.is_empty() {
                ("file-write", String::new())
            } else {
                let mut detail = format!("file-delete: {target}");
                if let Some(archived) = event
                    .fields
                    .get("Archived")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" archived={archived}"));
                }
                ("file-write", detail)
            }
        }
        25 => {
            let image = event
                .fields
                .get("Image")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let kind_tamper = event
                .fields
                .get("Type")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let guid = event.process_guid.as_deref().unwrap_or("-");
            (
                "process-start",
                format!("process-tampering: {kind_tamper} {image} guid={guid}"),
            )
        }
        27..=29 => {
            let target = event
                .fields
                .get("TargetFilename")
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("");
            if target.is_empty() {
                ("file-write", String::new())
            } else {
                let tag = match event.id {
                    27 => "file-block-exec",
                    28 => "file-block-shred",
                    _ => "file-exec-detected",
                };
                let mut detail = format!("{tag}: {target}");
                if let Some(hashes) = event
                    .fields
                    .get("Hashes")
                    .map(String::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    detail.push_str(&format!(" hashes={hashes}"));
                }
                ("file-write", detail)
            }
        }
        _ => return Ok(None),
    };
    let single_line = raw.1.replace(['\r', '\n', '\t'], " ").trim().to_owned();
    let trimmed = if single_line.len() > MAX_DETAIL {
        let mut end = MAX_DETAIL;
        while !single_line.is_char_boundary(end) {
            end -= 1;
        }
        single_line[..end].trim_end().to_owned()
    } else {
        single_line
    };
    ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= MAX_DETAIL
            && !trimmed.chars().any(char::is_control),
        "invalid or missing detail for Sysmon event {}",
        event.id
    );
    Ok(Some((raw.0, trimmed)))
}

fn parse_sysmon_events(xml: &str) -> Result<Vec<ParsedSysmonEvent>> {
    ensure!(!xml.trim().is_empty(), "Sysmon XML input is empty");
    ensure!(
        xml.contains("<Event"),
        "no <Event> elements found in Sysmon XML"
    );

    let mut events = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_start) = find_event_start(&xml[cursor..]) {
        let abs_start = cursor + rel_start;
        let rel_end = xml[abs_start..]
            .find("</Event>")
            .context("unterminated <Event> element in Sysmon XML")?;
        let abs_end = abs_start + rel_end + "</Event>".len();
        let block = &xml[abs_start..abs_end];
        cursor = abs_end;

        let Some(event) = parse_single_event(block)? else {
            continue;
        };
        events.push(event);
        ensure!(
            events.len() <= MAX_RAW_EVENTS,
            "Sysmon XML exceeds 20,000 events; export a narrower log"
        );
    }
    ensure!(
        !events.is_empty(),
        "no supported Sysmon events (Event ID 1-29) found in XML"
    );
    Ok(events)
}

fn find_event_start(haystack: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(pos) = haystack[offset..].find("<Event") {
        let idx = offset + pos;
        let after = haystack.as_bytes().get(idx + "<Event".len()).copied();
        if matches!(after, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            return Some(idx);
        }
        offset = idx + "<Event".len();
    }
    None
}

fn parse_single_event(block: &str) -> Result<Option<ParsedSysmonEvent>> {
    let Some(id_raw) = extract_tag_inner_text(block, "EventID") else {
        return Ok(None);
    };
    let Ok(id) = id_raw.trim().parse::<u16>() else {
        return Ok(None);
    };
    if !matches!(id, 1..=29) {
        return Ok(None);
    }

    let mut fields = BTreeMap::new();
    let mut pos = 0usize;
    while let Some(rel) = block[pos..].find("<Data") {
        let tag_start = pos + rel;
        let next_byte = block.as_bytes().get(tag_start + 5).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            pos = tag_start + 5;
            continue;
        }
        let Some(open_end_rel) = block[tag_start..].find('>') else {
            bail!("malformed <Data> start tag in Sysmon XML");
        };
        let open_end = tag_start + open_end_rel;
        let open_tag = &block[tag_start..=open_end];
        let name = extract_attr(open_tag, "Name").unwrap_or_default();
        if open_tag.trim_end().ends_with("/>") {
            if !name.is_empty() {
                fields.insert(decode_xml_entities(&name), String::new());
            }
            pos = open_end + 1;
            continue;
        }
        let Some(close_rel) = block[open_end + 1..].find("</Data>") else {
            bail!("unterminated <Data> element in Sysmon XML");
        };
        let value_raw = &block[open_end + 1..open_end + 1 + close_rel];
        if !name.is_empty() {
            fields.insert(
                decode_xml_entities(&name),
                decode_xml_entities(value_raw.trim()),
            );
        }
        pos = open_end + 1 + close_rel + "</Data>".len();
    }

    let raw_guid = fields
        .get("ProcessGuid")
        .or_else(|| fields.get("SourceProcessGuid"))
        .map(String::as_str);
    let process_guid = match raw_guid {
        Some(raw) => match normalize_guid(raw) {
            Ok(g) => Some(g),
            Err(_) => return Ok(None),
        },
        None if matches!(id, 4 | 6 | 16 | 19..=21) => None,
        None => return Ok(None),
    };
    let parent_process_guid = fields
        .get("ParentProcessGuid")
        .and_then(|raw| normalize_guid(raw).ok());

    let timestamp = extract_time_created(block)
        .or_else(|| normalize_utc_time(fields.get("UtcTime").map(String::as_str)?))
        .context("Sysmon event missing TimeCreated/@SystemTime or valid UtcTime")?;

    Ok(Some(ParsedSysmonEvent {
        id,
        timestamp,
        process_guid,
        parent_process_guid,
        fields,
    }))
}

fn extract_tag_inner_text(block: &str, tag: &str) -> Option<String> {
    let needle = format!("<{tag}");
    let mut offset = 0usize;
    while let Some(pos) = block[offset..].find(&needle) {
        let idx = offset + pos;
        let after = block.as_bytes().get(idx + needle.len()).copied();
        if matches!(after, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            let gt = idx + block[idx..].find('>')?;
            let close = format!("</{tag}>");
            let end = gt + 1 + block[gt + 1..].find(&close)?;
            return Some(decode_xml_entities(&block[gt + 1..end]));
        }
        offset = idx + needle.len();
    }
    None
}

fn extract_time_created(block: &str) -> Option<String> {
    let idx = block.find("<TimeCreated")?;
    let gt = idx + block[idx..].find('>')?;
    let raw = extract_attr(&block[idx..=gt], "SystemTime")?;
    let trimmed = decode_xml_entities(raw.trim());
    if time::OffsetDateTime::parse(&trimmed, &time::format_description::well_known::Rfc3339).is_ok()
    {
        return Some(trimmed);
    }
    None
}

fn normalize_utc_time(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // Sysmon UtcTime commonly uses "YYYY-MM-DD HH:MM:SS.fff".
    let (date, time_part) = trimmed.split_once(' ')?;
    let candidate = format!("{date}T{time_part}Z");
    if time::OffsetDateTime::parse(&candidate, &time::format_description::well_known::Rfc3339)
        .is_ok()
    {
        Some(candidate)
    } else {
        None
    }
}

fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = tag[search_from..].find(attr_name) {
        let idx = search_from + rel;
        let prev = idx
            .checked_sub(1)
            .and_then(|i| tag.as_bytes().get(i).copied());
        let valid_prev = matches!(prev, Some(b' ' | b'\t' | b'\r' | b'\n'));
        let rest = &tag[idx + attr_name.len()..];
        let trimmed = rest.trim_start();
        if valid_prev && let Some(after_eq) = trimmed.strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            if let Some(quote) = after_eq
                .bytes()
                .next()
                .filter(|q| *q == b'"' || *q == b'\'')
            {
                let inner = &after_eq[1..];
                if let Some(end) = inner.find(quote as char) {
                    return Some(inner[..end].to_owned());
                }
            }
        }
        search_from = idx + attr_name.len();
    }
    None
}

fn extract_sha256(hashes: Option<&str>) -> Option<String> {
    let hashes = hashes?;
    let mut found = Vec::new();
    for part in hashes.split(',') {
        let trimmed = part.trim();
        if let Some((algo, digest)) = trimmed.split_once('=')
            && algo.trim().eq_ignore_ascii_case("SHA256")
        {
            let lower = digest.trim().to_ascii_lowercase();
            if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                found.push(lower);
            }
        }
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi) = input[i..].find(';')
        {
            let entity = &input[i + 1..i + semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = r#"<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <Provider Name="Microsoft-Windows-Sysmon"/>
      <EventID>1</EventID>
      <TimeCreated SystemTime="2026-11-29T10:00:00Z"/>
    </System>
    <EventData>
      <Data Name="ProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\loader &amp; drop.exe</Data>
      <Data Name="Hashes">MD5=00000000000000000000000000000000,SHA256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data>
      <Data Name="ParentProcessGuid">{00000000-0000-0000-0000-000000000000}</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>1</EventID>
      <TimeCreated SystemTime="2026-11-29T10:00:01Z"/>
    </System>
    <EventData>
      <Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data>
      <Data Name="Image">C:\Windows\System32\cmd.exe</Data>
      <Data Name="Hashes">SHA256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</Data>
      <Data Name="ParentProcessGuid">{11111111-1111-1111-1111-111111111111}</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>22</EventID>
      <TimeCreated SystemTime="2026-11-29T10:00:02Z"/>
    </System>
    <EventData>
      <Data Name="ProcessGuid">{22222222-2222-2222-2222-222222222222}</Data>
      <Data Name="QueryName">beacon.example.invalid</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>11</EventID>
      <TimeCreated SystemTime="2026-11-29T10:00:03Z"/>
    </System>
    <EventData>
      <Data Name="ProcessGuid">{99999999-9999-9999-9999-999999999999}</Data>
      <Data Name="TargetFilename">C:\Other\unrelated.txt</Data>
    </EventData>
  </Event>
</Events>"#;

    #[test]
    fn lists_processes_and_decodes_xml_entities() {
        let listed = list_processes(SAMPLE_XML).unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].guid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(listed[0].image, r"C:\Temp\loader & drop.exe");
        assert_eq!(listed[0].sha256, "a".repeat(64));
    }

    #[test]
    fn converts_descendant_tree_into_v1_capture_and_excludes_unrelated_pids() {
        let json = convert_xml_to_capture_json(
            SAMPLE_XML,
            "{11111111-1111-1111-1111-111111111111}",
            "sysmon-xml-test",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["schemaVersion"], 1);
        assert_eq!(val["caseId"], "sysmon-xml-test");
        assert_eq!(val["sampleSha256"], "a".repeat(64));
        assert_eq!(
            val["source"],
            "sysmon-xml:{11111111-1111-1111-1111-111111111111}"
        );
        let events = val["events"].as_array().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[2]["detail"], "beacon.example.invalid");
    }

    #[test]
    fn rejects_malformed_or_missing_guid() {
        assert!(list_processes("<Events></Events>").is_err());
        assert!(list_processes("<Event><EventData><Data Name=\"x\">unclosed").is_err());
        assert!(
            convert_xml_to_capture_json(
                SAMPLE_XML,
                "33333333-3333-3333-3333-333333333333",
                "bad-guid"
            )
            .is_err()
        );
    }

    #[test]
    fn converts_sysmon_event_ids_5_7_17_18_into_valid_v1_capture() {
        let xml = r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T10:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{aaaa1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\stager.exe</Data>
      <Data Name="Hashes">SHA256=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>7</EventID><TimeCreated SystemTime="2026-11-30T10:00:01Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{aaaa1111-1111-1111-1111-111111111111}</Data>
      <Data Name="ImageLoaded">C:\Users\Public\payload.dll</Data>
      <Data Name="Signed">false</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>17</EventID><TimeCreated SystemTime="2026-11-30T10:00:02Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{aaaa1111-1111-1111-1111-111111111111}</Data>
      <Data Name="PipeName">\vespdex_pipe</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>5</EventID><TimeCreated SystemTime="2026-11-30T10:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{aaaa1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\stager.exe</Data>
      <Data Name="ProcessId">4242</Data>
    </EventData>
  </Event>
</Events>"#;
        let json = convert_xml_to_capture_json(
            xml,
            "aaaa1111-1111-1111-1111-111111111111",
            "sysmon-ext-case",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let evs = val["events"].as_array().unwrap();
        assert_eq!(evs.len(), 4);
        assert!(
            evs[1]["detail"]
                .as_str()
                .unwrap()
                .starts_with("image-load:")
        );
        assert!(evs[1].get("processGuid").is_none());
        assert_eq!(evs[2]["kind"], "file-write");
        assert_eq!(evs[2]["detail"], r"named-pipe: \vespdex_pipe");
        assert_eq!(
            evs[2]["processGuid"],
            "aaaa1111-1111-1111-1111-111111111111"
        );
        assert!(evs[3]["detail"].as_str().unwrap().contains("process-stop:"));
        assert!(evs[3]["detail"].as_str().unwrap().contains("pid=4242"));
        assert!(evs[3].get("processGuid").is_none());
    }

    #[test]
    fn converts_sysmon_event_ids_1_cmd_and_8_10_15() {
        let xml = r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T11:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{cccc1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
      <Data Name="CommandLine">powershell.exe -nop -w hidden</Data>
      <Data Name="RuleName">T1059.001</Data>
      <Data Name="Hashes">SHA256=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>8</EventID><TimeCreated SystemTime="2026-11-30T11:00:01Z"/></System>
    <EventData>
      <Data Name="SourceProcessGuid">{cccc1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetProcessGuid">{dddd2222-2222-2222-2222-222222222222}</Data>
      <Data Name="TargetImage">C:\Windows\System32\svchost.exe</Data>
      <Data Name="StartAddress">0x00007FF600001000</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>10</EventID><TimeCreated SystemTime="2026-11-30T11:00:02Z"/></System>
    <EventData>
      <Data Name="SourceProcessGuid">{cccc1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetProcessGuid">{eeee3333-3333-3333-3333-333333333333}</Data>
      <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
      <Data Name="GrantedAccess">0x1010</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>15</EventID><TimeCreated SystemTime="2026-11-30T11:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{cccc1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetFilename">C:\Users\Public\doc.bin:Zone.Identifier</Data>
      <Data Name="RuleName">ADS</Data>
    </EventData>
  </Event>
</Events>"#;
        let json = convert_xml_to_capture_json(
            xml,
            "cccc1111-1111-1111-1111-111111111111",
            "sysmon-adv-case",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let evs = val["events"].as_array().unwrap();
        assert_eq!(evs.len(), 4);
        assert!(
            evs[0]["detail"]
                .as_str()
                .unwrap()
                .contains("cmd=powershell.exe -nop -w hidden")
        );
        assert!(
            evs[0]["detail"]
                .as_str()
                .unwrap()
                .contains("[rule=T1059.001]")
        );
        assert!(
            evs[1]["detail"]
                .as_str()
                .unwrap()
                .contains("remote-thread:")
        );
        assert!(evs[1].get("processGuid").is_none());
        assert!(
            evs[2]["detail"]
                .as_str()
                .unwrap()
                .contains("process-access:")
        );
        assert!(evs[2].get("processGuid").is_none());
        assert_eq!(evs[3]["kind"], "file-write");
        assert!(evs[3]["detail"].as_str().unwrap().contains("ads-stream:"));
    }

    #[test]
    fn converts_sysmon_event_ids_2_23_25_26() {
        let xml = r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T12:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddd1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\hollow.exe</Data>
      <Data Name="Hashes">SHA256=DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>2</EventID><TimeCreated SystemTime="2026-11-30T12:00:01Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddd1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetFilename">C:\Temp\dropped.dll</Data>
      <Data Name="CreationUtcTime">2020-01-01 00:00:00.000</Data>
      <Data Name="PreviousCreationUtcTime">2026-11-30 12:00:01.000</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>23</EventID><TimeCreated SystemTime="2026-11-30T12:00:02Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddd1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetFilename">C:\Temp\dropped.dll</Data>
      <Data Name="Archived">true</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>25</EventID><TimeCreated SystemTime="2026-11-30T12:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{dddd1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Windows\System32\svchost.exe</Data>
      <Data Name="Type">Image is replaced</Data>
    </EventData>
  </Event>
</Events>"#;
        let json = convert_xml_to_capture_json(
            xml,
            "dddd1111-1111-1111-1111-111111111111",
            "sysmon-tamper-case",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let evs = val["events"].as_array().unwrap();
        assert_eq!(evs.len(), 4);
        assert!(evs[1]["detail"].as_str().unwrap().starts_with("timestomp:"));
        assert!(
            evs[2]["detail"]
                .as_str()
                .unwrap()
                .starts_with("file-delete:")
        );
        assert!(
            evs[3]["detail"]
                .as_str()
                .unwrap()
                .starts_with("process-tampering:")
        );
        assert!(evs[3].get("processGuid").is_none());
    }

    #[test]
    fn converts_sysmon_event_ids_6_19_20_21_24() {
        let xml = r#"<Events>
  <Event>
    <System><EventID>6</EventID><TimeCreated SystemTime="2026-11-30T11:59:59Z"/></System>
    <EventData>
      <Data Name="ImageLoaded">C:\Windows\System32\drivers\prior.sys</Data>
      <Data Name="Signed">true</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T12:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{eeee1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\wmi_dropper.exe</Data>
      <Data Name="Hashes">SHA256=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>6</EventID><TimeCreated SystemTime="2026-11-30T12:00:01Z"/></System>
    <EventData>
      <Data Name="ImageLoaded">C:\Temp\unsigned_rootkit.sys</Data>
      <Data Name="Signed">false</Data>
      <Data Name="SignatureStatus">Invalid</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>21</EventID><TimeCreated SystemTime="2026-11-30T12:00:02Z"/></System>
    <EventData>
      <Data Name="Operation">Created</Data>
      <Data Name="Consumer">CommandLineEventConsumer.Name="Persist"</Data>
      <Data Name="Filter">__EventFilter.Name="BootFilter"</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>24</EventID><TimeCreated SystemTime="2026-11-30T12:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{eeee1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Session">1</Data>
      <Data Name="ClientInfo">C:\Temp\wmi_dropper.exe</Data>
    </EventData>
  </Event>
</Events>"#;
        let json = convert_xml_to_capture_json(
            xml,
            "eeee1111-1111-1111-1111-111111111111",
            "sysmon-wmi-drv-case",
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let evs = val["events"].as_array().unwrap();
        assert_eq!(evs.len(), 4);
        assert!(
            evs[1]["detail"]
                .as_str()
                .unwrap()
                .starts_with("driver-load:")
        );
        assert!(evs[1].get("processGuid").is_none());
        assert_eq!(evs[2]["kind"], "registry-write");
        assert!(
            evs[2]["detail"]
                .as_str()
                .unwrap()
                .starts_with("wmi-event: id=21")
        );
        assert!(
            evs[3]["detail"]
                .as_str()
                .unwrap()
                .starts_with("clipboard: session=1")
        );
        assert_eq!(
            evs[3]["processGuid"],
            "eeee1111-1111-1111-1111-111111111111"
        );
    }

    #[test]
    fn converts_sysmon_event_ids_9_16_27_28_29() {
        let xml = r#"<Events>
  <Event>
    <System><EventID>1</EventID><TimeCreated SystemTime="2026-11-30T13:00:00Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{ffff1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Image">C:\Temp\accessor.exe</Data>
      <Data Name="Hashes">SHA256=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>9</EventID><TimeCreated SystemTime="2026-11-30T13:00:01Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{ffff1111-1111-1111-1111-111111111111}</Data>
      <Data Name="Device">\Device\HarddiskVolume3</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>16</EventID><TimeCreated SystemTime="2026-11-30T13:00:02Z"/></System>
    <EventData>
      <Data Name="State">Stopped</Data>
      <Data Name="SchemaVersion">4.90</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>27</EventID><TimeCreated SystemTime="2026-11-30T13:00:03Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{ffff1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetFilename">C:\Temp\blocked.exe</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>29</EventID><TimeCreated SystemTime="2026-11-30T13:00:04Z"/></System>
    <EventData>
      <Data Name="ProcessGuid">{ffff1111-1111-1111-1111-111111111111}</Data>
      <Data Name="TargetFilename">C:\Temp\detected.exe</Data>
      <Data Name="Hashes">SHA256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</Data>
    </EventData>
  </Event>
</Events>"#;
        let json =
            convert_xml_to_capture_json(xml, "ffff1111-1111-1111-1111-111111111111", "sysmon-ext2")
                .unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        let evs = val["events"].as_array().unwrap();
        assert_eq!(evs.len(), 5);
        assert!(
            evs[1]["detail"]
                .as_str()
                .unwrap()
                .starts_with("raw-access-read:")
        );
        assert!(
            evs[2]["detail"]
                .as_str()
                .unwrap()
                .starts_with("sysmon-config: state=Stopped")
        );
        assert!(
            evs[3]["detail"]
                .as_str()
                .unwrap()
                .starts_with("file-block-exec:")
        );
        assert!(
            evs[4]["detail"]
                .as_str()
                .unwrap()
                .starts_with("file-exec-detected:")
        );
    }
}
