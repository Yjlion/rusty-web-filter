//! Log export as CSV or a minimal XLSX workbook.

use std::io::Write;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{MgmtServer, json_error};
use crate::logstore::{BLOCK_COLUMNS, POLICY_CHANGE_COLUMNS, REQUEST_COLUMNS, now_ts};

const MAX_EXPORT_ROWS: usize = 500_000;

#[derive(Deserialize)]
pub struct ExportQuery {
    kind: Option<String>,
    format: Option<String>,
    start: Option<String>,
    end: Option<String>,
}

fn cell(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn col_letters(mut col: usize) -> String {
    let mut s = String::new();
    col += 1;
    while col > 0 {
        col -= 1;
        s.insert(0, (b'A' + (col % 26) as u8) as char);
        col /= 26;
    }
    s
}

pub fn build_xlsx(sheet: &str, columns: &[&str], rows: &[Map<String, Value>]) -> std::io::Result<Vec<u8>> {
    let mut x = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">"#,
    );
    for (i, c) in columns.iter().enumerate() {
        x.push_str(&format!(
            r#"<c r="{}1" t="inlineStr"><is><t xml:space="preserve">{}</t></is></c>"#,
            col_letters(i),
            xml_escape(c)
        ));
    }
    x.push_str("</row>");
    for (ri, row) in rows.iter().enumerate() {
        let rn = ri + 2;
        x.push_str(&format!(r#"<row r="{rn}">"#));
        for (ci, c) in columns.iter().enumerate() {
            let r = format!("{}{rn}", col_letters(ci));
            match row.get(*c) {
                Some(Value::Number(n)) => x.push_str(&format!(r#"<c r="{r}"><v>{n}</v></c>"#)),
                v => x.push_str(&format!(
                    r#"<c r="{r}" t="inlineStr"><is><t xml:space="preserve">{}</t></is></c>"#,
                    xml_escape(&cell(v))
                )),
            }
        }
        x.push_str("</row>");
    }
    x.push_str("</sheetData></worksheet>");
    let parts = [
        ("[Content_Types].xml", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#.to_string()),
        ("_rels/.rels", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#.to_string()),
        ("xl/workbook.xml", format!(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="{}" sheetId="1" r:id="rId1"/></sheets></workbook>"#, xml_escape(sheet))),
        ("xl/_rels/workbook.xml.rels", r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#.to_string()),
        ("xl/worksheets/sheet1.xml", x),
    ];
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in parts {
        zw.start_file(name, opts).map_err(std::io::Error::other)?;
        zw.write_all(content.as_bytes())?;
    }
    Ok(zw.finish().map_err(std::io::Error::other)?.into_inner())
}

pub async fn export_logs(State(s): State<Arc<MgmtServer>>, Query(q): Query<ExportQuery>) -> Response {
    let kind = q.kind.unwrap_or_else(|| "requests".into());
    let format = q.format.unwrap_or_else(|| "csv".into());
    let columns: &[&str] = match kind.as_str() {
        "requests" => REQUEST_COLUMNS,
        "blocks" => BLOCK_COLUMNS,
        "policy_changes" => POLICY_CHANGE_COLUMNS,
        _ => return json_error(StatusCode::BAD_REQUEST, "kind must be one of ['requests', 'blocks', 'policy_changes']"),
    };
    if format != "csv" && format != "xlsx" {
        return json_error(StatusCode::BAD_REQUEST, "format must be one of ['csv', 'xlsx']");
    }
    let start = q.start.and_then(|v| v.parse().ok()).unwrap_or(0);
    let end = q.end.and_then(|v| v.parse().ok()).unwrap_or_else(now_ts);
    let reader = s.rt.logs.reader().clone();
    let k2 = kind.clone();
    let rows = tokio::task::spawn_blocking(move || reader.rows_in_range(&k2, start, end)).await.unwrap_or_default();
    if rows.len() > MAX_EXPORT_ROWS {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "Export would return {} rows which exceeds the {MAX_EXPORT_ROWS}-row limit. Narrow the date range.",
                rows.len()
            ),
        );
    }
    let base = format!("{kind}-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    let (body, ctype, ext) = if format == "csv" {
        let mut w = csv::Writer::from_writer(vec![]);
        let _ = w.write_record(columns);
        for r in &rows {
            let _ = w.write_record(columns.iter().map(|c| cell(r.get(*c))));
        }
        (w.into_inner().unwrap_or_default(), "text/csv", "csv")
    } else {
        match build_xlsx(&kind, columns, &rows) {
            Ok(b) => (b, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "xlsx build failed").into_response(),
        }
    };
    let mut r = body.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    r.headers_mut()
        .insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&format!("attachment; filename=\"{base}.{ext}\"")).unwrap());
    r
}
