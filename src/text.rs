//! Formatação de números no padrão brasileiro (vírgula decimal).

pub fn fixed0(value: f64) -> String {
    // Soma 0.0 para que -0 vire 0.
    format!("{:.0}", value.round() + 0.0)
}

pub fn fixed1(value: f64) -> String {
    format!("{:.1}", (value * 10.0).round() / 10.0 + 0.0).replace('.', ",")
}

/// Uma casa decimal, omitida quando é zero.
pub fn trimmed1(value: f64) -> String {
    let text = fixed1(value);
    text.strip_suffix(",0").map(str::to_string).unwrap_or(text)
}

pub fn percent1(value: f64) -> String {
    fixed1(value) + "%"
}

pub fn rate(bytes_per_second: f64) -> String {
    size(bytes_per_second) + "/s"
}

pub fn size(mut bytes: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut unit = 0;
    while bytes >= 1024.0 && unit < UNITS.len() - 1 {
        bytes /= 1024.0;
        unit += 1;
    }
    if unit == 0 { fixed0(bytes) + " B" } else { format!("{} {}", fixed1(bytes), UNITS[unit]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_numbers() {
        assert_eq!(size(799.0), "799 B");
        assert_eq!(size(1536.0), "1,5 KB");
        assert_eq!(size(32.0 * f64::from(1 << 30)), "32,0 GB");
        assert_eq!(rate(0.0), "0 B/s");
        assert_eq!(trimmed1(2.0), "2");
        assert_eq!(trimmed1(1.84), "1,8");
        assert_eq!(fixed0(-0.2), "0");
        assert_eq!(percent1(0.25), "0,3%");
    }
}
