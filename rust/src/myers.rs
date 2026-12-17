#![forbid(unsafe_code)]
//! Bounded Myers O(ND) shortest edit script over line slices.

pub(crate) const MAX_D: usize = 2048;

pub(crate) struct MyersDiff {
    pub(crate) matches: Vec<(usize, usize)>,
    pub(crate) inserted_b: Vec<usize>,
}

/// Compute a shortest edit script between `a` and `b` bounded by `MAX_D`.
/// Returns matching `(a_idx, b_idx)` pairs in ascending order and inserted `b` indices,
/// or `None` if the edit distance exceeds `MAX_D`.
pub(crate) fn diff(a: &[&[u8]], b: &[&[u8]]) -> Option<MyersDiff> {
    let (n, m) = (a.len(), b.len());
    let max_d = (n + m).min(MAX_D);
    let off = max_d as isize;
    let mut v = vec![-1i32; 2 * max_d + 1];
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut found = None;
    'search: for d in 0..=max_d {
        let d_i = d as isize;
        let mut snap = Vec::with_capacity(d + 1);
        for k in (-d_i..=d_i).step_by(2) {
            let x_init = if d == 0 {
                Some(0i32)
            } else {
                let down = (k < d_i)
                    .then(|| v[(k + 1 + off) as usize])
                    .filter(|&x| x >= 0 && (x as isize - k) <= m as isize);
                let right = (k > -d_i)
                    .then(|| v[(k - 1 + off) as usize])
                    .filter(|&x| x >= 0 && x < n as i32)
                    .map(|x| x + 1);
                match (down, right) {
                    (Some(dn), Some(rt)) => Some(if rt <= dn { dn } else { rt }),
                    (Some(dn), None) => Some(dn),
                    (None, Some(rt)) => Some(rt),
                    (None, None) => None,
                }
            };
            let Some(mut x) = x_init else {
                v[(k + off) as usize] = -1;
                snap.push(-1);
                continue;
            };
            let mut xu = x as usize;
            let mut yu = (x as isize - k) as usize;
            while xu < n && yu < m && a[xu] == b[yu] {
                xu += 1;
                yu += 1;
            }
            x = xu as i32;
            v[(k + off) as usize] = x;
            snap.push(x);
            if xu == n && yu == m {
                found = Some(d);
                break 'search;
            }
        }
        trace.push(snap);
    }
    let edit_d = found?;
    let mut matches = Vec::new();
    let mut inserted_b = Vec::new();
    let mut x = n as i32;
    let mut y = m as i32;
    for d in (1..=edit_d).rev() {
        let prev = &trace[d - 1];
        let prev_d = (d - 1) as isize;
        let get = |k: isize| -> Option<i32> {
            if k < -prev_d || k > prev_d {
                return None;
            }
            let val = prev[((k + prev_d) / 2) as usize];
            (val >= 0).then_some(val)
        };
        let k = x as isize - y as isize;
        let dn = get(k + 1).filter(|&px| px <= x && (px as isize - k) <= y as isize);
        let rt = get(k - 1).filter(|&px| px < x && (px as isize + 1 - k) <= y as isize);
        let (prev_k, prev_x) = match (dn, rt) {
            (Some(px_d), Some(px_r)) => {
                if px_r < px_d {
                    (k + 1, px_d)
                } else {
                    (k - 1, px_r)
                }
            }
            (Some(px_d), None) => (k + 1, px_d),
            (None, Some(px_r)) => (k - 1, px_r),
            (None, None) => return None,
        };
        let prev_y = (prev_x as isize - prev_k) as i32;
        let (mid_x, mid_y) = if prev_k == k + 1 {
            inserted_b.push(prev_y as usize);
            (prev_x, prev_y + 1)
        } else {
            (prev_x + 1, prev_y)
        };
        for step in (0..(x - mid_x)).rev() {
            matches.push(((mid_x + step) as usize, (mid_y + step) as usize));
        }
        x = prev_x;
        y = prev_y;
    }
    for step in (0..x).rev() {
        matches.push((step as usize, step as usize));
    }
    matches.reverse();
    Some(MyersDiff { matches, inserted_b })
}
