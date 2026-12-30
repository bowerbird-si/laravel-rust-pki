//! UTC date-time representation for ASN.1 `UTCTime`, `GeneralizedTime`, and X.509 validity periods.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{PkiError, Result};

/// Century pivot for ASN.1 `UTCTime` (RFC 5280 §4.1.2.5.1): two-digit years `>= 50` map to
/// `1950..=1999`, and `< 50` map to `2000..=2049`.
pub const UTC_TIME_CENTURY_PIVOT: u16 = 50;

/// A validated UTC civil date and time with optional microsecond precision.
///
/// Used across `UTCTime`, `GeneralizedTime`, X.509 `Validity`, `AttCertValidityPeriod`, and
/// certification path validation without exposing external date-time crate types in the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    microsecond: u32,
}

impl UtcDateTime {
    /// Creates a new validated UTC date-time with zero fractional seconds.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any calendar or clock component is out of range
    /// (including invalid calendar days such as February 30).
    pub fn from_ymd_hms(year: i32, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Result<Self> {
        Self::from_ymd_hms_micro(year, month, day, hour, minute, second, 0)
    }

    /// Creates a new validated UTC date-time with microsecond precision (`0..=999_999`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any calendar, clock, or microsecond component is out of
    /// range.
    pub fn from_ymd_hms_micro(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        microsecond: u32,
    ) -> Result<Self> {
        if !(0..=9999).contains(&year) {
            return Err(PkiError::Asn1Decode(format!("year out of range: {year}")));
        }
        if !(1..=12).contains(&month) {
            return Err(PkiError::Asn1Decode(format!("month out of range: {month}")));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(PkiError::Asn1Decode(format!(
                "day {day} out of range for {year:04}-{month:02}"
            )));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(PkiError::Asn1Decode(format!(
                "time out of range: {hour:02}:{minute:02}:{second:02}"
            )));
        }
        if microsecond > 999_999 {
            return Err(PkiError::Asn1Decode(format!(
                "microseconds out of range: {microsecond}"
            )));
        }
        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            microsecond,
        })
    }

    /// Returns the current system clock time in UTC.
    #[must_use]
    pub fn now() -> Self {
        let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        Self::from_unix_timestamp(dur.as_secs() as i64, dur.subsec_micros())
    }

    /// Converts a Unix timestamp (seconds since 1970-01-01T00:00:00Z) and microseconds to
    /// [`UtcDateTime`].
    #[must_use]
    pub fn from_unix_timestamp(secs: i64, micros: u32) -> Self {
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        let hour = (sod / 3_600) as u8;
        let minute = ((sod % 3_600) / 60) as u8;
        let second = (sod % 60) as u8;
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            microsecond: micros.min(999_999),
        }
    }

    /// Returns the Unix timestamp in whole seconds.
    #[must_use]
    pub fn unix_timestamp(&self) -> i64 {
        let days = days_from_civil(self.year, self.month, self.day);
        days * 86_400 + i64::from(self.hour) * 3_600 + i64::from(self.minute) * 60 + i64::from(self.second)
    }

    /// Returns a copy with fractional seconds truncated to zero (RFC 5280 §4.1.2.5.2).
    #[must_use]
    pub const fn without_subseconds(self) -> Self {
        Self {
            microsecond: 0,
            ..self
        }
    }

    /// Calendar year (`0..=9999`).
    #[must_use]
    pub const fn year(&self) -> i32 {
        self.year
    }

    /// Calendar month (`1..=12`).
    #[must_use]
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// Day of month (`1..=31`).
    #[must_use]
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// Hour (`0..=23`).
    #[must_use]
    pub const fn hour(&self) -> u8 {
        self.hour
    }

    /// Minute (`0..=59`).
    #[must_use]
    pub const fn minute(&self) -> u8 {
        self.minute
    }

    /// Second (`0..=59`).
    #[must_use]
    pub const fn second(&self) -> u8 {
        self.second
    }

    /// Microsecond (`0..=999_999`).
    #[must_use]
    pub const fn microsecond(&self) -> u32 {
        self.microsecond
    }

    /// Parses an ISO 8601 / RFC 3339 UTC timestamp string (`YYYY-MM-DDTHH:MM:SS[.frac]Z` or
    /// `YYYY-MM-DD HH:MM:SS[.frac]`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the string is malformed or has invalid calendar values.
    pub fn parse_rfc3339(input: &str) -> Result<Self> {
        let s = input.trim();
        let s = s.strip_suffix('Z').or_else(|| s.strip_suffix('z')).unwrap_or(s);
        let (date_part, time_part) = s
            .split_once('T')
            .or_else(|| s.split_once('t'))
            .or_else(|| s.split_once(' '))
            .ok_or_else(|| PkiError::Asn1Decode(format!("invalid date-time: {input}")))?;
        let mut date_iter = date_part.split('-');
        let year = parse_u16_exact(date_iter.next().unwrap_or(""), 4)? as i32;
        let month = parse_u16_exact(date_iter.next().unwrap_or(""), 2)? as u8;
        let day = parse_u16_exact(date_iter.next().unwrap_or(""), 2)? as u8;
        if date_iter.next().is_some() {
            return Err(PkiError::Asn1Decode(format!("invalid date: {date_part}")));
        }
        let (hms, frac) = match time_part.split_once('.') {
            Some((h, f)) => (h, Some(f)),
            None => (time_part, None),
        };
        let mut time_iter = hms.split(':');
        let hour = parse_u16_exact(time_iter.next().unwrap_or(""), 2)? as u8;
        let minute = parse_u16_exact(time_iter.next().unwrap_or(""), 2)? as u8;
        let second = parse_u16_exact(time_iter.next().unwrap_or(""), 2)? as u8;
        if time_iter.next().is_some() {
            return Err(PkiError::Asn1Decode(format!("invalid time: {hms}")));
        }
        let micro = match frac {
            Some(f) => parse_fraction_micros(f)?,
            None => 0,
        };
        Self::from_ymd_hms_micro(year, month, day, hour, minute, second, micro)
    }

    /// Parses strict DER `UTCTime` (`YYMMDDHHMMSSZ`, RFC 5280 century pivot 50).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the syntax is invalid or the calendar date rolls over.
    pub fn parse_der_utc_time(raw: &str) -> Result<Self> {
        if !raw.is_ascii() {
            return Err(PkiError::Asn1Decode("expected ASCII time".into()));
        }
        let bytes = raw.as_bytes();
        if bytes.len() != 13 || bytes[12] != b'Z' {
            return Err(PkiError::Asn1Decode(format!("invalid DER UTCTime: {raw}")));
        }
        let yy = parse_u16_exact(&raw[0..2], 2)?;
        let year = if yy >= UTC_TIME_CENTURY_PIVOT {
            1900 + i32::from(yy)
        } else {
            2000 + i32::from(yy)
        };
        let month = parse_u16_exact(&raw[2..4], 2)? as u8;
        let day = parse_u16_exact(&raw[4..6], 2)? as u8;
        let hour = parse_u16_exact(&raw[6..8], 2)? as u8;
        let minute = parse_u16_exact(&raw[8..10], 2)? as u8;
        let second = parse_u16_exact(&raw[10..12], 2)? as u8;
        Self::from_ymd_hms(year, month, day, hour, minute, second)
    }

    /// Parses strict DER `GeneralizedTime` (`YYYYMMDDHHMMSS[.frac]Z`, rejecting trailing zeros in
    /// fractional seconds per X.690 §11.7.3).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the syntax is invalid, has trailing fractional zeros,
    /// or has invalid calendar components.
    pub fn parse_der_generalized_time(raw: &str) -> Result<Self> {
        if !raw.is_ascii() {
            return Err(PkiError::Asn1Decode("expected ASCII time".into()));
        }
        let body = raw
            .strip_suffix('Z')
            .ok_or_else(|| PkiError::Asn1Decode(format!("GeneralizedTime must end with Z: {raw}")))?;
        let (main, frac) = match body.split_once('.') {
            Some((m, f)) => {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PkiError::Asn1Decode(format!(
                        "invalid fractional seconds in GeneralizedTime: {raw}"
                    )));
                }
                if f.ends_with('0') {
                    return Err(PkiError::Asn1Decode(format!(
                        "GeneralizedTime fractional seconds must not have trailing zeros: {raw}"
                    )));
                }
                (m, Some(f))
            }
            None => (body, None),
        };
        if main.len() != 14 {
            return Err(PkiError::Asn1Decode(format!(
                "invalid DER GeneralizedTime: {raw}"
            )));
        }
        let year = parse_u16_exact(&main[0..4], 4)? as i32;
        let month = parse_u16_exact(&main[4..6], 2)? as u8;
        let day = parse_u16_exact(&main[6..8], 2)? as u8;
        let hour = parse_u16_exact(&main[8..10], 2)? as u8;
        let minute = parse_u16_exact(&main[10..12], 2)? as u8;
        let second = parse_u16_exact(&main[12..14], 2)? as u8;
        let micro = match frac {
            Some(f) => parse_fraction_micros(f)?,
            None => 0,
        };
        Self::from_ymd_hms_micro(year, month, day, hour, minute, second, micro)
    }

    /// Encodes as DER `UTCTime` (`YYMMDDHHMMSSZ`).
    #[must_use]
    pub fn to_der_utc_time(&self) -> String {
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            self.year.rem_euclid(100),
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second
        )
    }

    /// Encodes as DER `GeneralizedTime` (`YYYYMMDDHHMMSS[.frac]Z` with no trailing fractional
    /// zeros).
    #[must_use]
    pub fn to_der_generalized_time(&self) -> String {
        if self.microsecond == 0 {
            format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}Z",
                self.year, self.month, self.day, self.hour, self.minute, self.second
            )
        } else {
            let frac_full = format!("{:06}", self.microsecond);
            let frac = frac_full.trim_end_matches('0');
            format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}.{frac}Z",
                self.year, self.month, self.day, self.hour, self.minute, self.second
            )
        }
    }

    /// Formats as RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SS[.frac]Z`).
    #[must_use]
    pub fn to_rfc3339(&self) -> String {
        if self.microsecond == 0 {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                self.year, self.month, self.day, self.hour, self.minute, self.second
            )
        } else {
            let frac_full = format!("{:06}", self.microsecond);
            let frac = frac_full.trim_end_matches('0');
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{frac}Z",
                self.year, self.month, self.day, self.hour, self.minute, self.second
            )
        }
    }
}

impl fmt::Display for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

fn parse_u16_exact(s: &str, expected_len: usize) -> Result<u16> {
    if s.len() != expected_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PkiError::Asn1Decode(format!(
            "expected {expected_len} digits, got {s:?}"
        )));
    }
    s.parse::<u16>()
        .map_err(|_| PkiError::Asn1Decode(format!("invalid numeric field: {s:?}")))
}

fn parse_fraction_micros(f: &str) -> Result<u32> {
    if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PkiError::Asn1Decode(format!("invalid fractional seconds: {f:?}")));
    }
    let mut micro = 0u32;
    let mut scale = 100_000u32;
    for b in f.bytes().take(6) {
        micro += u32::from(b - b'0') * scale;
        scale /= 10;
    }
    Ok(micro)
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-date to days-since-1970-01-01 conversion.
const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-since-1970-01-01 to civil-date conversion.
const fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u8, d as u8)
}
