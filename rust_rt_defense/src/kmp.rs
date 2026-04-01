#[derive(Debug, Clone)]
struct CompiledSignature {
    label: String,
    pattern: Vec<u8>,
    lps: Vec<usize>,
}

pub fn compute_lps(pattern: &[u8]) -> Vec<usize> {
    if pattern.is_empty() {
        return Vec::new();
    }

    let mut lps = vec![0usize; pattern.len()];
    let mut length = 0usize;
    let mut i = 1usize;

    while i < pattern.len() {
        if pattern[i] == pattern[length] {
            length += 1;
            lps[i] = length;
            i += 1;
        } else if length != 0 {
            length = lps[length - 1];
        } else {
            lps[i] = 0;
            i += 1;
        }
    }

    lps
}

pub fn kmp_search(text: &[u8], pattern: &[u8], lps: &[usize]) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if text.is_empty() || pattern.len() > text.len() {
        return false;
    }

    let mut i = 0usize;
    let mut j = 0usize;

    while i < text.len() {
        if pattern[j] == text[i] {
            i += 1;
            j += 1;

            if j == pattern.len() {
                return true;
            }
        } else if j != 0 {
            j = lps[j - 1];
        } else {
            i += 1;
        }
    }

    false
}

#[derive(Debug, Clone)]
pub struct KmpMatcher {
    signatures: Vec<CompiledSignature>,
}

impl KmpMatcher {
    pub fn new(raw_signatures: &[String]) -> Self {
        let signatures = raw_signatures
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| {
                let pattern = s.as_bytes().to_vec();
                let lps = compute_lps(&pattern);
                CompiledSignature {
                    label: s.to_string(),
                    pattern,
                    lps,
                }
            })
            .collect();

        Self { signatures }
    }

    pub fn find_match(&self, payload: &[u8]) -> Option<String> {
        for sig in &self.signatures {
            if kmp_search(payload, &sig.pattern, &sig.lps) {
                return Some(sig.label.clone());
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.signatures.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{compute_lps, kmp_search, KmpMatcher};

    #[test]
    fn test_compute_lps_known_case() {
        let p = b"ABABCABAB";
        let got = compute_lps(p);
        let expected = vec![0, 0, 1, 2, 0, 1, 2, 3, 4];
        assert_eq!(got, expected);
    }

    #[test]
    fn test_kmp_search_found() {
        let text = b"GET / HTTP/1.1\r\nUser-Agent: LOIC\r\n";
        let pat = b"User-Agent: LOIC";
        let lps = compute_lps(pat);
        assert!(kmp_search(text, pat, &lps));
    }

    #[test]
    fn test_kmp_search_not_found() {
        let text = b"GET /index.html HTTP/1.1\r\nHost: local\r\n";
        let pat = b"Nmap Scripting Engine";
        let lps = compute_lps(pat);
        assert!(!kmp_search(text, pat, &lps));
    }

    #[test]
    fn test_matcher_finds_signature() {
        let matcher = KmpMatcher::new(&[
            "LOIC_TANGO_DOWN".to_string(),
            "Nmap Scripting Engine".to_string(),
        ]);
        let payload = b"Mozilla/5.0 (compatible; Nmap Scripting Engine)";
        assert_eq!(matcher.find_match(payload), Some("Nmap Scripting Engine".to_string()));
    }
}
