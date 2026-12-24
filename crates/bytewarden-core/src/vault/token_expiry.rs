//! Shared rules for the public expiration date on a developer secure note.
//! Only read public dates after the caller has authorized access to the note.

use bitwarden_vault::{FieldType, FieldView};
use chrono::NaiveDate;

pub const FIELD: &str = "到期日 (UTC)";

pub fn parse(value: &str) -> Option<NaiveDate> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes.iter().filter(|b| b.is_ascii_digit()).count() != 8
    {
        return None;
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()
}

/// Existing notes can contain repeated fields, including dates in any order.
pub fn reminder_days<'a>(
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
    today: NaiveDate,
) -> Option<i64> {
    days_until(earliest(fields)?, today)
}

fn earliest<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<NaiveDate> {
    fields
        .into_iter()
        .filter(|(name, _)| name.trim() == FIELD)
        .filter_map(|(_, value)| parse(value))
        .min()
}

pub(super) fn note_date(fields: &[FieldView]) -> Option<NaiveDate> {
    earliest(
        fields
            .iter()
            .filter(|f| f.r#type == FieldType::Text)
            .filter_map(|f| Some((f.name.as_deref()?, f.value.as_deref()?))),
    )
}

pub(super) fn days_until(date: NaiveDate, today: NaiveDate) -> Option<i64> {
    let days = (date - today).num_days();
    (days <= 30).then_some(days)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_earliest_valid_date_and_an_inclusive_utc_window() {
        let today = NaiveDate::from_ymd_opt(2028, 2, 29).unwrap();
        let dates = [
            ("OTHER", "2020-01-01"),
            (FIELD, "2028-02-30"),
            (FIELD, "2028-04-01"),
            (FIELD, "2028-03-30"),
            (FIELD, "2028-02-29"),
            (" 到期日 (UTC) ", "2028-02-28"),
        ];
        assert_eq!(reminder_days(dates[..3].iter().copied(), today), None);
        assert_eq!(reminder_days(dates[..4].iter().copied(), today), Some(30));
        assert_eq!(reminder_days(dates[..5].iter().copied(), today), Some(0));
        assert_eq!(reminder_days(dates, today), Some(-1));
        assert_eq!(reminder_days(dates.into_iter().rev(), today), Some(-1));
        for invalid in ["2027-02-29", "2028-2-29", "2028-02- 3", "2028/02/29", ""] {
            assert!(parse(invalid).is_none());
        }
    }
}
