//! Calendar helpers on unix seconds (UTC), so the core never needs a date library.

pub const DAY: i64 = 86_400;

/// `YYYY-MM` for a unix timestamp. Anonymous rows never show anything more precise.
pub fn month_label(ts: i64) -> String {
    let z = ts.div_euclid(DAY) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn months_cover_leap_years_and_the_epoch() {
        assert_eq!(month_label(0), "1970-01");
        assert_eq!(month_label(951_782_400), "2000-02"); // 2000-02-29
        assert_eq!(month_label(951_868_800), "2000-03"); // 2000-03-01
        assert_eq!(month_label(1_798_675_200), "2026-12");
        assert_eq!(month_label(-1), "1969-12");
    }
}
