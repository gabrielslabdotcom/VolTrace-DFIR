//! Timestamp normalization. Volatility 2 and 3 print times in different shapes.

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Utc};

/// Normalize a plugin timestamp to `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
///
/// Volatility prints UTC, so a value without an offset is read as UTC. Zero
/// FILETIME and Unix epoch values mean "not set" and return `None`.
pub fn normalize(raw: &str) -> Option<String> {
    parse(raw).map(format_utc)
}

/// Seconds since 1970, as body files use. Zero and earlier mean no time.
pub fn from_epoch(seconds: i64) -> Option<String> {
    DateTime::from_timestamp(seconds, 0).filter(|value| value.year() >= 1980).map(format_utc)
}

pub fn parse(raw: &str) -> Option<DateTime<Utc>> {
    let text = raw.trim();
    if text.len() < 10 || !text.is_char_boundary(10) {
        return None;
    }
    let value = parse_any(text)?;
    if value.year() < 1980 {
        return None;
    }
    Some(value)
}

fn parse_any(text: &str) -> Option<DateTime<Utc>> {
    if let Ok(value) = DateTime::parse_from_rfc3339(text) {
        return Some(value.with_timezone(&Utc));
    }
    // "2012-07-22 02:42:32 UTC+0000" (Volatility 2)
    let compact = text.replacen(" UTC", " ", 1);
    let compact = compact.trim();
    for pattern in ["%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(value) = DateTime::parse_from_str(compact, pattern) {
            return Some(value.with_timezone(&Utc));
        }
    }
    for pattern in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
        if let Ok(value) = NaiveDateTime::parse_from_str(compact, pattern) {
            return Some(value.and_utc());
        }
    }
    NaiveDate::parse_from_str(compact, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map(|value| value.and_utc())
}

fn format_utc(value: DateTime<Utc>) -> String {
    value.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volatility_2_and_3_times_agree() {
        let expected = Some("2012-07-22T02:42:32.000000Z".to_string());
        assert_eq!(normalize("2012-07-22 02:42:32 UTC+0000"), expected);
        assert_eq!(normalize("2012-07-22T02:42:32+00:00"), expected);
        assert_eq!(normalize("2012-07-22 02:42:32.000000"), expected);
        assert_eq!(normalize("2012-07-22 02:42:32+00:00"), expected);
        assert_eq!(normalize("2012-07-22T04:42:32+02:00"), expected);
    }

    #[test]
    fn unset_and_unreadable_times_are_none() {
        for raw in ["", "-", "unknown", "1601-01-01T00:00:00+00:00", "1970-01-01 00:00:00 UTC+0000"] {
            assert_eq!(normalize(raw), None, "{raw}");
        }
    }
}
