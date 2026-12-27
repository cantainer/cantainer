//! Sizes and durations as `cant` prints them (`cant build`'s lock summary, and through the
//! CLI's progress output, `cant push` and `pull`).

use std::time::Duration;

/// `1.2 GB`, `230.1 MB`, `512 kB`, `12 B` (powers of 1000, like the summary sizes in `cant`).
pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", b / 1e9)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", b / 1e6)
    } else if bytes >= 1_000 {
        format!("{:.0} kB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// `0.4 s`, `40 s`, `3 min`, `1 h 5 min`.
pub fn duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 10 {
        format!("{:.1} s", d.as_secs_f64())
    } else if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", s.div_ceil(60))
    } else {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_durations_read_plainly() {
        assert_eq!(size(12), "12 B");
        assert_eq!(size(512_000), "512 kB");
        assert_eq!(size(230_100_000), "230.1 MB");
        assert_eq!(size(1_200_000_000), "1.2 GB");
        assert_eq!(duration(Duration::from_millis(412)), "0.4 s");
        assert_eq!(duration(Duration::from_secs(40)), "40 s");
        assert_eq!(duration(Duration::from_secs(61)), "2 min");
        assert_eq!(duration(Duration::from_secs(3900)), "1 h 5 min");
    }
}
