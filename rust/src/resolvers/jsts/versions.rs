//! Which versions of the compiler a range means, as far as major and minor.

/// The first and the last version that a project may use, `major * 1000 + minor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Versions(u32, u32);

/// How many of the versions are in a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fit {
    None,
    /// Also if the range is written in a way that is not read here.
    Some,
    All,
}

const LAST: u32 = u32::MAX;

impl Versions {
    /// The versions for the `request` of a dependency. Without a number, every version since 5.0.
    pub fn allowed(request: &str) -> Self {
        interval(request).filter(|(from, _)| *from > 0).map_or(Self(5000, LAST), |(from, to)| Self(from, to))
    }

    pub fn fit(self, range: &str) -> Fit {
        let mut best = Fit::None;
        for part in range.split("||") {
            best = match interval(part) {
                Some((from, to)) if from <= self.0 && self.1 <= to => return Fit::All,
                Some((from, to)) if to < self.0 || self.1 < from => best,
                _ => Fit::Some,
            };
        }
        best
    }
}

/// What all comparators of `part` have in common.
fn interval(part: &str) -> Option<(u32, u32)> {
    let part = [">=", "<=", ">", "<", "=", "~", "^"].iter().fold(part.to_owned(), |part, sign| part.replace(&format!("{sign} "), sign));
    part.split_whitespace().map(comparator).try_fold((0, LAST), |(from, to), next| {
        let (low, high) = next?;
        Some((from.max(low), to.min(high)))
    })
}

fn comparator(text: &str) -> Option<(u32, u32)> {
    let version = text.trim_start_matches(['>', '<', '=', '~', '^']);
    let sign = &text[..text.len() - version.len()];
    if matches!(version, "*" | "x" | "X") {
        return Some((0, LAST));
    }
    let mut numbers = version.split('.').map(|number| if matches!(number, "x" | "X" | "*") { Some(None) } else { number.parse::<u16>().ok().map(Some) });
    let major = u32::from(numbers.next()???) * 1000;
    let minor = numbers.next().unwrap_or(Some(None))?.map(|minor| u32::from(minor.min(999)));
    let first = major + minor.unwrap_or(0);
    let last = major + minor.unwrap_or(999);
    // The number behind the minor one changes nothing for `typesVersions`, but a comparator without it means all of them.
    let has_patch = version.split('.').count() > 2;
    match sign {
        ">=" => Some((first, LAST)),
        ">" => Some((if has_patch { first } else { last + 1 }, LAST)),
        "<" => Some((0, if has_patch && !version.ends_with(".0") { last } else { first.checked_sub(1)? })),
        "<=" => Some((0, last)),
        "^" => Some((first, major + 999)),
        "" | "=" | "~" => Some((first, last)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_holds_all_versions_of_a_project_or_some_or_none() {
        for (request, range, fit) in [
            ("^5.4.2", ">=5", Fit::All),
            ("^5.4.2", ">=5.0 <6", Fit::All),
            ("^5.4.2", "<5", Fit::None),
            ("^5.4.2", "<=5.6", Fit::Some),
            ("~4.9.5", ">=4.2 <5 || >=6", Fit::All),
            ("4.9.5", "> 4.9", Fit::None),
            ("4.9.5", "4.x", Fit::All),
            ("5.0.4", "<5.0", Fit::None),
            ("5.0.4", "<5.0.9", Fit::All),
            ("5.0.4", "4 - 5", Fit::Some),
            ("5.0.4", "", Fit::All),
            ("latest", ">=5", Fit::All),
            ("*", "<=3.9", Fit::None),
            ("", ">=5.2", Fit::Some),
            ("", "*", Fit::All),
        ] {
            assert_eq!(Versions::allowed(request).fit(range), fit, "{request} in {range}");
        }
    }
}
