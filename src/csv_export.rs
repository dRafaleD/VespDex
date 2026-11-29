use crate::{Event, Report};

pub(crate) fn encode<'a>(report: &Report, events: impl Iterator<Item = &'a Event>) -> String {
    let mut csv =
        String::from("timestamp,kind,process_guid,parent_process_guid,process_image,detail\r\n");
    for event in events {
        let guid = event.process_guid.as_deref().unwrap_or_default();
        let image = if guid.is_empty() {
            None
        } else {
            report.processes.get(guid).and_then(|p| p.image.as_deref())
        }
        .unwrap_or_default();
        let fields = [
            &event.timestamp,
            event.kind.key(),
            guid,
            event.parent_process_guid.as_deref().unwrap_or_default(),
            image,
            &event.detail,
        ];
        for (column, field) in fields.iter().enumerate() {
            if column != 0 {
                csv.push(',');
            }
            push_field(&mut csv, field);
        }
        csv.push_str("\r\n");
    }
    csv
}

pub(crate) fn push_field(csv: &mut String, field: &str) {
    csv.push('"');
    // These prefixes can be interpreted as formulas when a CSV opens in a spreadsheet.
    if field
        .trim_start()
        .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
        || field.starts_with(['\t', '\r', '\n'])
    {
        csv.push('\'');
    }
    for character in field.chars() {
        if character == '"' {
            csv.push('"');
        }
        csv.push(character);
    }
    csv.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_report;

    #[test]
    fn encodes_all_report_events_and_guards_formulas() {
        let report = demo_report().unwrap();
        let csv = encode(&report, report.events.iter());
        assert_eq!(csv.lines().count(), report.events.len() + 1);
        assert!(csv.contains(r#""demo-worker.exe","demo-output.txt""#));

        let mut cell = String::new();
        push_field(&mut cell, "file,\"sample\".txt");
        assert_eq!(cell, "\"file,\"\"sample\"\".txt\"");
        for text in ["=1+1", "  +2", "-2", "@name", "＝1", "\ttext"] {
            cell.clear();
            push_field(&mut cell, text);
            assert_eq!(cell, format!("\"'{text}\""));
        }
    }
}
