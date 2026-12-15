//! Framing and record decoding for the `com.apple.os_trace_relay` unified log stream.
//!
//! The legacy `syslog_relay` stream omits the Wallet Info/Debug resource lookup
//! events on modern iOS releases. The unified activity stream uses framed
//! messages: one byte for the frame type, four bytes for the payload length,
//! and then the payload.
//!
//! Plist frames (type 1) encode their length as big-endian. Activity records
//! (type 2) encode their length as little-endian. Activity records contain a
//! 129-byte header followed by length-delimited process, image and message
//! strings.

pub const SERVICE_NAME: &str = "com.apple.os_trace_relay";
pub const FRAME_PLIST: u8 = 1;
pub const FRAME_ACTIVITY: u8 = 2;

const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const MIN_RECORD_HEADER: usize = 129;
const PID_ALL: u64 = u32::MAX as u64;
const MESSAGE_FILTER_ALL: u64 = 0xFFFF;
const STREAM_FLAGS: u64 = 0x3C;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFrame {
    Plist(Vec<u8>),
    Activity(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ActivityRecord {
    pub process: String,
    pub image: String,
    pub message: String,
}

/// Build the `StartActivity` request sent to `com.apple.os_trace_relay`.
pub fn start_activity_request() -> plist::Value {
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "Request".to_string(),
        plist::Value::String("StartActivity".to_string()),
    );
    dict.insert(
        "Pid".to_string(),
        plist::Value::Integer(plist::Integer::from(PID_ALL)),
    );
    dict.insert(
        "MessageFilter".to_string(),
        plist::Value::Integer(plist::Integer::from(MESSAGE_FILTER_ALL)),
    );
    dict.insert(
        "StreamFlags".to_string(),
        plist::Value::Integer(plist::Integer::from(STREAM_FLAGS)),
    );
    plist::Value::Dictionary(dict)
}

/// Serialize a plist message using the big-endian length prefix expected by lockdownd services.
pub fn encode_plist_message(value: &plist::Value) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    plist::to_writer_binary(&mut payload, value)
        .map_err(|error| format!("Failed to serialize plist message: {error}"))?;
    let length =
        u32::try_from(payload.len()).map_err(|_| "Plist message is too large".to_string())?;
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(&payload);
    Ok(framed)
}

/// Incrementally decodes framed messages from arbitrary stream chunks.
#[derive(Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    pub fn next_frame(&mut self) -> Result<Option<LogFrame>, String> {
        if self.buffer.len() < 5 {
            return Ok(None);
        }

        let frame_type = self.buffer[0];
        let length = match frame_type {
            FRAME_PLIST => u32::from_be_bytes([
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
                self.buffer[4],
            ]) as usize,
            FRAME_ACTIVITY => u32::from_le_bytes([
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
                self.buffer[4],
            ]) as usize,
            other => return Err(format!("unsupported log frame type {other}")),
        };

        if length == 0 || length > MAX_FRAME_LEN {
            return Err(format!("invalid log frame length {length}"));
        }

        let total_len = 5 + length;
        if self.buffer.len() < total_len {
            return Ok(None);
        }

        let payload = self.buffer[5..total_len].to_vec();
        self.buffer.drain(..total_len);
        match frame_type {
            FRAME_PLIST => Ok(Some(LogFrame::Plist(payload))),
            FRAME_ACTIVITY => Ok(Some(LogFrame::Activity(payload))),
            _ => unreachable!("frame type was validated above"),
        }
    }
}

fn read_le16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn read_le32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
        *bytes.get(offset + 2)?,
        *bytes.get(offset + 3)?,
    ]))
}

fn decode_field(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let bytes = &bytes[..end];
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => bytes.iter().map(|&byte| char::from(byte)).collect(),
    }
}

fn last_path_component(text: String) -> String {
    text.rsplit(['/', '\\'])
        .next()
        .filter(|component| !component.is_empty())
        .map(str::to_string)
        .unwrap_or(text)
}

pub fn parse_activity_record(payload: &[u8]) -> Option<ActivityRecord> {
    if payload.len() < MIN_RECORD_HEADER || payload[0] != FRAME_ACTIVITY {
        return None;
    }

    let header_len = read_le32(payload, 5)? as usize;
    if !(MIN_RECORD_HEADER..=payload.len()).contains(&header_len) {
        return None;
    }

    let process_len = read_le16(payload, 37)? as usize;
    let image_len = read_le16(payload, 107)? as usize;
    let message_len = read_le32(payload, 109)? as usize;
    if process_len == 0 || message_len == 0 {
        return None;
    }

    let text_len = process_len
        .checked_add(image_len)?
        .checked_add(message_len)?;
    if text_len > payload.len() - header_len {
        return None;
    }

    let text = &payload[header_len..header_len + text_len];
    let process = decode_field(&text[..process_len]);
    let image_start = process_len;
    let image_end = image_start + image_len;
    let image = decode_field(&text[image_start..image_end]);
    let message = decode_field(&text[image_end..image_end + message_len]);

    Some(ActivityRecord {
        process: last_path_component(process),
        image: last_path_component(image),
        message,
    })
}

/// Format one activity record as a single line for the Swift card parser.
pub fn format_activity_line(record: &ActivityRecord) -> String {
    let message = record.message.replace('\r', " ").replace('\n', " ");
    format!("{}({}): {}", record.process, record.image, message)
}

const DIAGNOSTIC_MARKERS: &[&str] = &[
    "passids[",
    "pkpass",
    ".pkcache",
    "pdcardfilemanager",
    "pdpasslibrary",
    "verificationcheck",
    "selected pass",
    "dashboard loading",
    "setactivepaymentapplet",
    "requestedapplet",
    "setactiveapplet",
    "payment pass id",
    "passid",
    "uniqueid",
    "nfexpressmodemanager",
    "globalset",
    "insession",
    "express mode",
    "expressmode",
];

const CRITICAL_DIAGNOSTIC_MARKERS: &[&str] = &[
    "requestedapplet",
    "setactivepaymentapplet",
    "setactiveapplet",
    "passids[",
    "globalset",
    "insession",
    "pkpass",
    "nfexpressmodemanager",
    "express mode",
    "expressmode",
];

fn is_token_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '+' | '_' | '-')
}

fn is_boundary(character: Option<char>) -> bool {
    character.is_none_or(|value| !is_token_character(value))
}

fn flush_diagnostic_token(token: &mut String, output: &mut String) {
    if token.is_empty() {
        return;
    }
    let length = token.len();
    let only_digits = token.bytes().all(|byte| byte.is_ascii_digit());
    let unpadded = token.trim_end_matches('=');
    let all_hex = !unpadded.is_empty() && unpadded.bytes().all(|byte| byte.is_ascii_hexdigit());
    let has_digit = token.bytes().any(|byte| byte.is_ascii_digit());
    let has_upper = token.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_lower = token.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_base64_marker = token.contains('+') || token.contains('=');
    let alphabetic_only = token.bytes().all(|byte| byte.is_ascii_alphabetic());
    let should_redact = (length >= 8 && only_digits)
        || (length >= 12 && (has_digit || has_base64_marker))
        || (length >= 16 && all_hex)
        || (length >= 27 && !alphabetic_only);

    if should_redact {
        let label = if only_digits {
            "NUM"
        } else if all_hex && !token.contains('=') {
            "HEX"
        } else if has_base64_marker || (has_digit && has_upper && has_lower) {
            "B64"
        } else {
            "TOK"
        };
        output.push_str(&format!("<{label}:{length}>"));
    } else {
        output.push_str(token);
    }
    token.clear();
}

/// Redact long identifiers and digit sequences from a diagnostic log sample.
pub fn redact_diagnostic_text(line: &str) -> String {
    let mut output = String::new();
    let mut token = String::new();
    let mut characters = line.chars().peekable();

    while let Some(character) = characters.next() {
        if character == '=' {
            let looks_like_padding = token.len() >= 12
                && token
                    .bytes()
                    .any(|byte| byte.is_ascii_digit() || byte == b'+')
                && is_boundary(characters.peek().copied());
            if looks_like_padding {
                token.push('=');
                flush_diagnostic_token(&mut token, &mut output);
            } else {
                flush_diagnostic_token(&mut token, &mut output);
                output.push('=');
            }
            continue;
        }
        if is_token_character(character) {
            token.push(character);
            continue;
        }
        flush_diagnostic_token(&mut token, &mut output);
        if character.is_whitespace() {
            if !output.ends_with(' ') {
                output.push(' ');
            }
        } else {
            output.push(character);
        }
    }
    flush_diagnostic_token(&mut token, &mut output);

    let trimmed = output.trim();
    let lower = line.to_ascii_lowercase();
    let limit = if CRITICAL_DIAGNOSTIC_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        1800
    } else {
        420
    };
    if trimmed.chars().count() > limit {
        format!("{}…", trimmed.chars().take(limit).collect::<String>())
    } else {
        trimmed.to_string()
    }
}

/// Return a redacted diagnostic sample for high-signal Wallet log lines.
pub fn diagnostic_sample(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("bluetoothd(") || lower.starts_with("locationd(") {
        return None;
    }
    if !DIAGNOSTIC_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return None;
    }
    Some(redact_diagnostic_text(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_record() -> Vec<u8> {
        let process = b"/usr/libexec/passd\0";
        let image = b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\0";
        let message = b"Resource lookup\n\tResult        : file:///var/mobile/Library/Passes/Cards/OM6NYhwXMZrAw0sRUjR62wmF4ZQ=.pkpass/en.lproj/actions.strings\0";
        let mut record = vec![0u8; MIN_RECORD_HEADER];
        record[0] = FRAME_ACTIVITY;
        record[5..9].copy_from_slice(&(MIN_RECORD_HEADER as u32).to_le_bytes());
        record[37..39].copy_from_slice(&(process.len() as u16).to_le_bytes());
        record[107..109].copy_from_slice(&(image.len() as u16).to_le_bytes());
        record[109..113].copy_from_slice(&(message.len() as u32).to_le_bytes());
        record.extend_from_slice(process);
        record.extend_from_slice(image);
        record.extend_from_slice(message);
        record
    }

    fn frame_bytes(frame_type: u8, payload: &[u8]) -> Vec<u8> {
        let length = payload.len() as u32;
        let mut output = vec![frame_type];
        if frame_type == FRAME_PLIST {
            output.extend_from_slice(&length.to_be_bytes());
        } else {
            output.extend_from_slice(&length.to_le_bytes());
        }
        output.extend_from_slice(payload);
        output
    }

    fn ack_frame_bytes() -> Vec<u8> {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "Status".to_string(),
            plist::Value::String("RequestSuccessful".to_string()),
        );
        let mut payload = Vec::new();
        plist::to_writer_binary(&mut payload, &plist::Value::Dictionary(dict)).unwrap();
        frame_bytes(FRAME_PLIST, &payload)
    }

    #[test]
    fn start_activity_request_has_expected_fields() {
        let request = start_activity_request();
        let dict = request.as_dictionary().expect("dictionary request");
        assert_eq!(
            dict.get("Request").and_then(|value| value.as_string()),
            Some("StartActivity")
        );
        assert_eq!(
            dict.get("Pid")
                .and_then(|value| value.as_unsigned_integer()),
            Some(PID_ALL)
        );
        assert_eq!(
            dict.get("MessageFilter")
                .and_then(|value| value.as_unsigned_integer()),
            Some(MESSAGE_FILTER_ALL)
        );
        assert_eq!(
            dict.get("StreamFlags")
                .and_then(|value| value.as_unsigned_integer()),
            Some(STREAM_FLAGS)
        );
    }

    #[test]
    fn request_framing_round_trips() {
        let framed = encode_plist_message(&start_activity_request()).unwrap();
        let length = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        assert_eq!(length, framed.len() - 4);
        let value: plist::Value = plist::from_bytes(&framed[4..]).unwrap();
        assert_eq!(
            value
                .as_dictionary()
                .and_then(|dict| dict.get("Request"))
                .and_then(|request| request.as_string()),
            Some("StartActivity")
        );
    }

    #[test]
    fn frames_handle_fragmentation_and_coalescing() {
        let mut wire = ack_frame_bytes();
        wire.extend_from_slice(&frame_bytes(FRAME_ACTIVITY, &fixture_record()));

        for chunk in [1usize, 3, 5, 17, wire.len()] {
            let mut decoder = FrameDecoder::new();
            let mut frames = Vec::new();
            for part in wire.chunks(chunk) {
                decoder.push(part);
                while let Some(frame) = decoder.next_frame().unwrap() {
                    frames.push(frame);
                }
            }
            assert_eq!(frames.len(), 2);
            match &frames[0] {
                LogFrame::Plist(payload) => {
                    let value: plist::Value = plist::from_bytes(payload).unwrap();
                    assert_eq!(
                        value
                            .as_dictionary()
                            .and_then(|dict| dict.get("Status"))
                            .and_then(|status| status.as_string()),
                        Some("RequestSuccessful")
                    );
                }
                other => panic!("expected plist frame, got {other:?}"),
            }
            assert_eq!(frames[1], LogFrame::Activity(fixture_record()));
        }
    }

    #[test]
    fn frames_reject_malformed_input() {
        let cases = [
            vec![3, 1, 0, 0, 0],
            vec![FRAME_PLIST, 0, 0, 0, 0],
            vec![FRAME_ACTIVITY, 0xFF, 0xFF, 0xFF, 0x7F],
        ];
        for wire in cases {
            let mut decoder = FrameDecoder::new();
            decoder.push(&wire);
            assert!(decoder.next_frame().is_err());
        }
    }

    #[test]
    fn incomplete_frame_waits_for_more_bytes() {
        let wire = frame_bytes(FRAME_ACTIVITY, &fixture_record());
        let mut decoder = FrameDecoder::new();
        decoder.push(&wire[..wire.len() - 1]);
        assert_eq!(decoder.next_frame().unwrap(), None);
        decoder.push(&wire[wire.len() - 1..]);
        assert_eq!(
            decoder.next_frame().unwrap(),
            Some(LogFrame::Activity(fixture_record()))
        );
    }

    #[test]
    fn records_decode_process_image_and_message() {
        let record = parse_activity_record(&fixture_record()).expect("valid record");
        assert_eq!(record.process, "passd");
        assert_eq!(record.image, "CoreFoundation");
        assert!(record.message.starts_with("Resource lookup\n"));
        let line = format_activity_line(&record);
        assert!(!line.contains('\n'));
        assert!(
            line.contains("/Cards/OM6NYhwXMZrAw0sRUjR62wmF4ZQ=.pkpass/en.lproj/actions.strings")
        );
    }

    #[test]
    fn records_reject_malformed_payloads() {
        let record = fixture_record();
        assert!(parse_activity_record(&record[..128]).is_none());
        assert!(parse_activity_record(&record[..record.len() - 1]).is_none());

        for (offset, value) in [(5usize, u32::MAX), (109, u32::MAX)] {
            let mut corrupt = record.clone();
            corrupt[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(parse_activity_record(&corrupt).is_none());
        }

        let mut corrupt = record.clone();
        corrupt[37..39].copy_from_slice(&0u16.to_le_bytes());
        assert!(parse_activity_record(&corrupt).is_none());

        let mut wrong_type = record.clone();
        wrong_type[0] = FRAME_PLIST;
        assert!(parse_activity_record(&wrong_type).is_none());
    }

    #[test]
    fn diagnostic_samples_are_redacted_and_filtered() {
        let wallet_line = "passd(CoreFoundation): Resource lookup /var/mobile/Library/Passes/Cards/OM6NYhwXMZrAw0sRUjR62wmF4ZQ=.pkpass";
        let sample = diagnostic_sample(wallet_line).expect("wallet sample");
        assert!(sample.contains("/Passes/Cards/<B64:28>.pkpass"));
        assert!(!sample.contains("OM6NYhwXMZrAw0sRUjR62wmF4ZQ="));

        let express = "nfcd(nfcd): -[NFExpressModeManager expressModesActive]:750 Delayed=NO";
        let express_sample = diagnostic_sample(express).expect("express sample");
        assert!(express_sample.contains("NFExpressModeManager"));
        assert!(express_sample.contains("expressModesActive"));

        let hex_line = "nfcd(nfcd): requestedApplet: identifier=0123456789abcdef0123456789abcdef";
        let hex_sample = diagnostic_sample(hex_line).expect("hex sample");
        assert!(hex_sample.contains("requestedApplet: identifier=<HEX:32>"));
        assert!(!hex_sample.contains("0123456789abcdef0123456789abcdef"));

        let base64_line =
            "nfcd(nfcd): requestedApplet: identifier=McwbKRGnu5FgHbT0L8h+9sqel7I= referencedApps";
        let base64_sample = diagnostic_sample(base64_line).expect("base64 sample");
        assert!(base64_sample.contains("identifier=<B64:28> referencedApps"));
        assert!(!base64_sample.contains("McwbKRGnu5FgHbT0L8h+9sqel7I="));

        let long_critical = format!(
            "nfcd(nfcd): requestedApplet: {} TAIL_MARKER",
            "x".repeat(500)
        );
        let long_sample = diagnostic_sample(&long_critical).expect("long sample");
        assert!(long_sample.contains("TAIL_MARKER"));

        assert!(diagnostic_sample(
            "bluetoothd(bluetoothd): Found device AppleTypesBitmap:<ID:256>"
        )
        .is_none());
        assert!(diagnostic_sample("locationd(locationd): CLAvengerScanner").is_none());
        assert!(diagnostic_sample("SpringBoard(SpringBoard): system heartbeat").is_none());
    }
}
