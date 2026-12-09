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
}
