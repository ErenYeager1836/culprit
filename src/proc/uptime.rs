//! Parser for `/proc/uptime`: `<uptime_seconds> <idle_seconds>`.

pub fn parse_uptime_seconds(contents: &str) -> Option<f64> {
    contents.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uptime() {
        assert_eq!(
            parse_uptime_seconds("123456.78 987654.32\n"),
            Some(123456.78)
        );
    }

    #[test]
    fn empty_is_none() {
        assert_eq!(parse_uptime_seconds(""), None);
    }
}
