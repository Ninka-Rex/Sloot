//! Local time, for archive names with the date in them (`{date}`) and dates given on the command line. Shared by
//! sloot and sloot-gui (`#[path]`), so it has no dependencies.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
mod win {
    #[repr(C)]
    pub struct SysTime {
        pub year: u16,
        pub month: u16,
        pub weekday: u16,
        pub day: u16,
        pub hour: u16,
        pub minute: u16,
        pub second: u16,
        pub ms: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetLocalTime(t: *mut SysTime);
        pub fn TzSpecificLocalTimeToSystemTime(tz: *const core::ffi::c_void, local: *const SysTime, utc: *mut SysTime) -> i32;
        pub fn SystemTimeToTzSpecificLocalTime(tz: *const core::ffi::c_void, utc: *const SysTime, local: *mut SysTime) -> i32;
        pub fn SystemTimeToFileTime(t: *const SysTime, ft: *mut u64) -> i32;
    }
}

/// Local date and time now: (year, month, day, hour, minute, second).
pub fn local_now() -> (u32, u32, u32, u32, u32, u32) {
    #[cfg(windows)]
    {
        let mut t: win::SysTime = unsafe { std::mem::zeroed() };
        unsafe { win::GetLocalTime(&mut t) };
        (t.year as u32, t.month as u32, t.day as u32, t.hour as u32, t.minute as u32, t.second as u32)
    }
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Tm {
            sec: i32,
            min: i32,
            hour: i32,
            mday: i32,
            mon: i32,
            year: i32,
            rest: [i64; 8], // the other fields: more room than any C library needs
        }
        unsafe extern "C" {
            fn time(t: *mut i64) -> i64;
            fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
        }
        let mut tm: Tm = unsafe { std::mem::zeroed() };
        let now = unsafe { time(std::ptr::null_mut()) };
        if unsafe { localtime_r(&now, &mut tm) }.is_null() {
            return (1970, 1, 1, 0, 0, 0);
        }
        ((tm.year + 1900) as u32, (tm.mon + 1) as u32, tm.mday as u32, tm.hour as u32, tm.min as u32, tm.sec as u32)
    }
}

/// A local date and time (year, month, day, hour, minute, second; already checked to be a real date) as a point in
/// time, with the daylight saving rule of that date.
pub fn local_to_system(t: (u32, u32, u32, u32, u32, u32)) -> Option<SystemTime> {
    let (y, mo, d, h, mi, s) = t;
    #[cfg(windows)]
    {
        let local = win::SysTime { year: y as u16, month: mo as u16, weekday: 0, day: d as u16, hour: h as u16, minute: mi as u16, second: s as u16, ms: 0 };
        let mut utc: win::SysTime = unsafe { std::mem::zeroed() };
        let mut ft = 0u64;
        if unsafe { win::TzSpecificLocalTimeToSystemTime(std::ptr::null(), &local, &mut utc) } == 0 || unsafe { win::SystemTimeToFileTime(&utc, &mut ft) } == 0 {
            return None;
        }
        // 100 ns steps since 1601
        let secs_1601_to_1970 = 11_644_473_600u64;
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs_1601_to_1970))?.checked_add(Duration::from_nanos(ft.checked_mul(100)?))
    }
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Tm {
            sec: i32,
            min: i32,
            hour: i32,
            mday: i32,
            mon: i32,
            year: i32,
            wday: i32,
            yday: i32,
            isdst: i32,
            rest: [i64; 4], // the other fields: more room than any C library needs
        }
        unsafe extern "C" {
            fn mktime(tm: *mut Tm) -> i64;
        }
        let mut tm: Tm = unsafe { std::mem::zeroed() };
        (tm.year, tm.mon, tm.mday, tm.hour, tm.min, tm.sec, tm.isdst) = (y as i32 - 1900, mo as i32 - 1, d as i32, h as i32, mi as i32, s as i32, -1);
        let t = unsafe { mktime(&mut tm) };
        // (-1 is also the second before 1970, local time; mktime's "cannot" is taken for it)
        if t == -1 {
            None
        } else if t >= 0 {
            Some(UNIX_EPOCH + Duration::from_secs(t as u64))
        } else {
            UNIX_EPOCH.checked_sub(Duration::from_secs(t.unsigned_abs()))
        }
    }
}

/// `name` with `{date}` (2026-12-07), `{time}` (14-05-09: no colons, Windows does not allow them) and `{datetime}`
/// replaced by the local time `t`.
pub fn expand_name(name: &str, t: (u32, u32, u32, u32, u32, u32)) -> String {
    let (y, mo, d, h, mi, s) = t;
    let date = format!("{y:04}-{mo:02}-{d:02}");
    let time = format!("{h:02}-{mi:02}-{s:02}");
    name.replace("{datetime}", &format!("{date}_{time}")).replace("{date}", &date).replace("{time}", &time)
}

/// A time given on the command line: a local date `2026-12-01`, a date and time `2026-12-01 14:30` (or `T`
/// between, seconds optional), or an age before `now`: `90m`, `12h`, `7d`, `2w`.
pub fn parse_when(s: &str, now: SystemTime) -> Result<SystemTime, String> {
    let s = s.trim();
    let bad = || format!("{s:?} is not a date (2026-12-01, 2026-12-01 14:30) or an age (90m, 12h, 7d, 2w)");
    if let Some(unit) = s.chars().last().filter(|c| c.is_ascii_alphabetic()) {
        let n: u64 = s[..s.len() - 1].trim().parse().map_err(|_| bad())?;
        let secs = match unit.to_ascii_lowercase() {
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 7 * 86400,
            _ => return Err(bad()),
        };
        return now.checked_sub(Duration::from_secs(n.checked_mul(secs).ok_or_else(bad)?)).ok_or_else(bad);
    }
    let (date, time) = match s.split_once([' ', 'T']) {
        Some((d, t)) => (d, t.trim()),
        None => (s, ""),
    };
    let num = |x: &str| x.parse::<u32>().map_err(|_| bad());
    let d: Vec<&str> = date.split('-').collect();
    let [y, mo, da] = d[..] else { return Err(bad()) };
    let (y, mo, da) = (num(y)?, num(mo)?, num(da)?);
    let t: Vec<&str> = if time.is_empty() { Vec::new() } else { time.split(':').collect() };
    let (h, mi, se) = match t[..] {
        [] => (0, 0, 0),
        [h, m] => (num(h)?, num(m)?, 0),
        [h, m, s] => (num(h)?, num(m)?, num(s)?),
        _ => return Err(bad()),
    };
    let days_in = |y: u32, m: u32| match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    // (from 1601, the first time Windows has, which archives keep times from)
    if !(1601..=9999).contains(&y) || !(1..=12).contains(&mo) || da == 0 || da > days_in(y, mo) || h > 23 || mi > 59 || se > 59 {
        return Err(bad());
    }
    local_to_system((y, mo, da, h, mi, se)).ok_or_else(bad)
}

/// Days since 1970-01-01 (Howard Hinnant's civil algorithm).
#[allow(dead_code)]
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// (year, month, day) from days since 1970-01-01.
#[allow(dead_code)]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

#[allow(dead_code)]
fn parse_utc_ymdh_m(s: &str) -> Option<(i64, u32, u32, u32, u32)> {
    let b = s.trim().as_bytes();
    if b.len() < 16 || b[4] != b'-' || b[7] != b'-' || (b[10] != b' ' && b[10] != b'T') || b[13] != b':' {
        return None;
    }
    let y: i64 = std::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let mo: u32 = std::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let d: u32 = std::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let h: u32 = std::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let mi: u32 = std::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 {
        return None;
    }
    Some((y, mo, d, h, mi))
}

/// Convert a UTC (y, mo, d, h, mi) to the OS local time zone (respecting DST for that date).
#[allow(dead_code)]
fn utc_to_local(y: i64, mo: u32, d: u32, h: u32, mi: u32) -> Option<(i64, u32, u32, u32, u32)> {
    #[cfg(windows)]
    {
        if !(1601..=9999).contains(&y) {
            return None;
        }
        let utc = win::SysTime { year: y as u16, month: mo as u16, weekday: 0, day: d as u16, hour: h as u16, minute: mi as u16, second: 0, ms: 0 };
        let mut loc: win::SysTime = unsafe { std::mem::zeroed() };
        if unsafe { win::SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut loc) } == 0 {
            return None;
        }
        Some((loc.year as i64, loc.month as u32, loc.day as u32, loc.hour as u32, loc.minute as u32))
    }
    #[cfg(unix)]
    {
        #[repr(C)]
        struct Tm {
            sec: i32,
            min: i32,
            hour: i32,
            mday: i32,
            mon: i32,
            year: i32,
            rest: [i64; 8],
        }
        unsafe extern "C" {
            fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
        }
        let secs = days_from_civil(y, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60;
        let mut tm: Tm = unsafe { std::mem::zeroed() };
        if unsafe { localtime_r(&secs, &mut tm) }.is_null() {
            return None;
        }
        Some((tm.year as i64 + 1900, (tm.mon + 1) as u32, tm.mday as u32, tm.hour as u32, tm.min as u32))
    }
}

/// Parse a fixed offset like `"+05:30"`, `"-08:00"`, or `"utc"` into minutes from UTC.
#[allow(dead_code)]
pub fn parse_tz_offset(tz: &str) -> Option<i32> {
    let t = tz.trim();
    if t.eq_ignore_ascii_case("utc") || t == "Z" {
        return Some(0);
    }
    let (sign, rest) = if let Some(r) = t.strip_prefix('+') {
        (1i32, r)
    } else if let Some(r) = t.strip_prefix('-') {
        (-1i32, r)
    } else {
        return None;
    };
    let (hs, ms) = rest.split_once(':')?;
    let h: i32 = hs.parse().ok()?;
    let m: i32 = ms.parse().ok()?;
    if !(0..=14).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(sign * (h * 60 + m))
}

/// Current local UTC offset in minutes (rounded to the nearest minute).
#[allow(dead_code)]
pub fn local_utc_offset_minutes() -> i32 {
    let (ly, lmo, ld, lh, lmi, ls) = local_now();
    let loc_secs = days_from_civil(ly as i64, lmo, ld) * 86_400 + lh as i64 * 3600 + lmi as i64 * 60 + ls as i64;
    let utc_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let diff = loc_secs - utc_secs;
    ((diff + if diff >= 0 { 30 } else { -30 }) / 60).clamp(-14 * 60, 14 * 60) as i32
}

/// Format an offset in minutes as `"UTC"`, `"UTC-8"`, `"UTC+5:30"`, etc.
#[allow(dead_code)]
pub fn fmt_offset_short(mins: i32) -> String {
    if mins == 0 {
        return "UTC".into();
    }
    let sign = if mins > 0 { '+' } else { '-' };
    let a = mins.abs();
    let (h, m) = (a / 60, a % 60);
    if m == 0 { format!("UTC{sign}{h}") } else { format!("UTC{sign}{h}:{m:02}") }
}

/// Short label for a time zone setting (`"local"` / `""`, `"utc"`, or `"+HH:MM"` / `"-HH:MM"`).
#[allow(dead_code)]
pub fn tz_short_label(tz: &str) -> String {
    let t = tz.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("local") {
        fmt_offset_short(local_utc_offset_minutes())
    } else if let Some(off) = parse_tz_offset(t) {
        fmt_offset_short(off)
    } else {
        "UTC".into()
    }
}

/// Convert a `"YYYY-MM-DD HH:MM"` UTC timestamp into the chosen time zone (`"local"`, `"utc"`, or `±HH:MM`).
#[allow(dead_code)]
pub fn format_utc_in_tz(utc_str: &str, tz: &str) -> String {
    let Some((y, mo, d, h, mi)) = parse_utc_ymdh_m(utc_str) else {
        return utc_str.to_string();
    };
    let t = tz.trim();
    let (oy, omo, od, oh, omi) = if t.is_empty() || t.eq_ignore_ascii_case("local") {
        utc_to_local(y, mo, d, h, mi).unwrap_or((y, mo, d, h, mi))
    } else if let Some(off_min) = parse_tz_offset(t) {
        if off_min == 0 {
            (y, mo, d, h, mi)
        } else {
            let total_min = days_from_civil(y, mo, d) * 1440 + h as i64 * 60 + mi as i64 + off_min as i64;
            let day = total_min.div_euclid(1440);
            let rem = total_min.rem_euclid(1440) as u32;
            let (cy, cmo, cd) = civil_from_days(day);
            (cy, cmo, cd, rem / 60, rem % 60)
        }
    } else {
        (y, mo, d, h, mi)
    };
    format!("{oy:04}-{omo:02}-{od:02} {oh:02}:{omi:02}")
}

/// Human-readable relative age of a `"YYYY-MM-DD HH:MM"` UTC timestamp against `now_secs` (Unix seconds).
#[allow(dead_code)]
pub fn relative_age_at(utc_str: &str, now_secs: i64) -> Option<String> {
    let (y, mo, d, h, mi) = parse_utc_ymdh_m(utc_str)?;
    let ts = days_from_civil(y, mo, d) * 86_400 + h as i64 * 3600 + mi as i64 * 60;
    let diff = now_secs - ts;
    if diff < 0 {
        return None;
    }
    if diff < 60 {
        return Some(format!("{diff} sec ago"));
    }
    let mins = diff / 60;
    if mins < 60 {
        return Some(if mins == 1 { "1 min ago".into() } else { format!("{mins} min ago") });
    }
    let hrs = mins / 60;
    let rem_m = mins % 60;
    if hrs < 24 {
        return Some(if rem_m == 0 {
            if hrs == 1 { "1 hour ago".into() } else { format!("{hrs} hours ago") }
        } else {
            format!("{hrs}h {rem_m}m ago")
        });
    }
    let days = hrs / 24;
    let rem_h = hrs % 24;
    if days < 7 {
        return Some(if rem_h == 0 {
            if days == 1 { "1 day ago".into() } else { format!("{days} days ago") }
        } else {
            format!("{days}d {rem_h}h ago")
        });
    }
    if days < 30 {
        return Some(format!("{days} days ago"));
    }
    let months = days / 30;
    if months < 12 {
        return Some(if months == 1 { "1 month ago".into() } else { format!("{months} months ago") });
    }
    let years = days / 365;
    let rem_mo = (days % 365) / 30;
    Some(if rem_mo == 0 {
        if years == 1 { "1 year ago".into() } else { format!("{years} years ago") }
    } else {
        format!("{years}y {rem_mo}mo ago")
    })
}

/// Human-readable relative age of a `"YYYY-MM-DD HH:MM"` UTC timestamp against the current clock.
#[allow(dead_code)]
pub fn relative_age(utc_str: &str) -> Option<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    relative_age_at(utc_str, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_get_the_date() {
        let t = (2026, 12, 7, 9, 5, 3);
        assert_eq!(expand_name("backup {date}.sloot", t), "backup 2026-12-07.sloot");
        assert_eq!(expand_name("b_{datetime}", t), "b_2026-12-07_09-05-03");
        assert_eq!(expand_name("{time}{time}", t), "09-05-0309-05-03");
        assert_eq!(expand_name("plain", t), "plain");
        let (y, mo, d, ..) = local_now();
        assert!(y >= 2024 && (1..=12).contains(&mo) && (1..=31).contains(&d));
        // local midnight is within a day of UTC midnight, and an hour later is an hour later
        let a = local_to_system((2026, 7, 1, 0, 0, 0)).unwrap();
        let utc = UNIX_EPOCH + Duration::from_secs(1_782_864_000); // 2026-07-01 00:00 UTC
        let off = if a > utc { a.duration_since(utc).unwrap() } else { utc.duration_since(a).unwrap() };
        assert!(off <= Duration::from_secs(14 * 3600), "{off:?}");
        assert_eq!(local_to_system((2026, 7, 1, 1, 0, 5)).unwrap().duration_since(a).unwrap(), Duration::from_secs(3605));
        // before 1970 too: a year before 1970-01-01 is 365 days before it, give or take a day for the time zone
        let early = parse_when("1969-01-01", SystemTime::now()).unwrap();
        let back = UNIX_EPOCH.duration_since(early).unwrap().as_secs();
        assert!((364 * 86400..=366 * 86400).contains(&back), "{back}");
        assert!(parse_when("1600-12-31", SystemTime::now()).is_err());
    }

    #[test]
    fn dates_and_ages() {
        let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(parse_when("7d", now).unwrap(), now - Duration::from_secs(7 * 86400));
        assert_eq!(parse_when("90m", now).unwrap(), now - Duration::from_secs(5400));
        assert_eq!(parse_when("2W", now).unwrap(), now - Duration::from_secs(14 * 86400));
        let d = parse_when("2026-02-28", now).unwrap();
        let d2 = parse_when("2026-02-28 12:00", now).unwrap();
        assert_eq!(d2.duration_since(d).unwrap(), Duration::from_secs(12 * 3600));
        assert_eq!(parse_when("2026-02-28T12:00:30", now).unwrap(), d2 + Duration::from_secs(30));
        for bad in ["", "7x", "d", "2026-02-29", "2026-13-01", "2026-1", "1600-12-31", "2026-01-01 24:00", "2026-01-01 1:2:3:4", "99999999999999999999d"] {
            assert!(parse_when(bad, now).is_err(), "{bad:?}");
        }
        assert!(parse_when("2024-02-29", now).is_ok());
    }

    #[test]
    fn tz_conversion() {
        assert_eq!(format_utc_in_tz("2026-12-11 02:30", "utc"), "2026-12-11 02:30");
        assert_eq!(format_utc_in_tz("2026-12-11 02:30", "-08:00"), "2026-12-10 18:30");
        assert_eq!(format_utc_in_tz("2026-12-11 22:45", "+05:30"), "2026-12-12 04:15");
        assert_eq!(format_utc_in_tz("", "-08:00"), "");
        assert_eq!(tz_short_label("utc"), "UTC");
        assert_eq!(tz_short_label("-08:00"), "UTC-8");
        assert_eq!(tz_short_label("+05:30"), "UTC+5:30");
        let base = days_from_civil(2026, 12, 11) * 86_400 + 12 * 3600;
        assert_eq!(relative_age_at("2026-12-11 12:00", base + 42).as_deref(), Some("42 sec ago"));
        assert_eq!(relative_age_at("2026-12-11 12:00", base + 900).as_deref(), Some("15 min ago"));
        assert_eq!(relative_age_at("2026-12-11 12:00", base + 3 * 3600 + 20 * 60).as_deref(), Some("3h 20m ago"));
        assert_eq!(relative_age_at("2026-12-11 12:00", base + 5 * 86_400).as_deref(), Some("5 days ago"));
    }
}
