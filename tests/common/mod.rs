//! What the two comparison runners share: the capabilities that OpenSSL has and BlazeSSL's crypto
//! engine lacks. `tests/engine.c capabilities` prints them for each library.

/// The capabilities that the probe printed as `capability NAME yes` or `no`.
pub fn parse_capabilities(text: &str) -> Vec<(String, bool)> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "capability" {
                return None;
            }
            let name = words.next()?.to_string();
            let has = words.next()? == "yes";
            Some((name, has))
        })
        .collect()
}

/// The comma-separated capabilities that OpenSSL has and BlazeSSL lacks, from the two outputs of
/// the probe. An empty string means there is no gap, which is what the default build gives.
pub fn gaps(openssl: &str, blazessl: &str) -> String {
    let blazessl = parse_capabilities(blazessl);
    let mut gaps = Vec::new();
    for (name, has) in parse_capabilities(openssl) {
        let ours = blazessl.iter().any(|(other, has)| *other == name && *has);
        if has && !ours {
            gaps.push(name);
        }
    }
    gaps.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_is_what_only_openssl_has() {
        let openssl = "capability post-quantum yes\ncapability ecdsa-p521 yes\n";
        let blazessl = "capability post-quantum no\ncapability ecdsa-p521 yes\n";
        assert_eq!(gaps(openssl, blazessl), "post-quantum");
        assert_eq!(gaps(openssl, openssl), "");
        assert_eq!(gaps(blazessl, openssl), "");
        assert_eq!(gaps("", blazessl), "");
    }
}
