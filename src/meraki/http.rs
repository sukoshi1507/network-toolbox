//! The real Dashboard API over HTTPS. TLS comes from the operating system
//! (Schannel on Windows), so a company's own certificate authority is trusted
//! like in the browser.

use super::{Api, BASE};
use std::time::Duration;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: usize = 3;
const MAX_RETRY_WAIT: u64 = 5;

pub struct Http {
    /// Wiped when the connection is dropped.
    key: Zeroizing<String>,
    agent: ureq::Agent,
}

impl Http {
    pub fn new(key: &str) -> Http {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // Redirects are followed by hand: the key must only go to Meraki.
            .max_redirects(0)
            .https_only(true)
            .timeout_global(Some(TIMEOUT))
            .build()
            .into();
        Http {
            key: Zeroizing::new(key.trim().to_owned()),
            agent,
        }
    }
}

/// Meraki answers with a redirect to the region that holds the organisation.
fn trusted_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', ':', '?']).next().unwrap_or("");
    host == "meraki.com"
        || host.ends_with(".meraki.com")
        || host == "meraki.cn"
        || host.ends_with(".meraki.cn")
}

impl Api for Http {
    fn get(&self, path: &str) -> Result<String, String> {
        let mut url = format!("{BASE}{path}");
        let mut retried = false;
        let mut redirects = 0;
        let authorization = Zeroizing::new(format!("Bearer {}", self.key.as_str()));
        loop {
            let mut response = self
                .agent
                .get(&url)
                .header("Authorization", authorization.as_str())
                .header("Accept", "application/json")
                .call()
                .map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            match status {
                200 => {
                    return response
                        .body_mut()
                        .read_to_string()
                        .map_err(|e| e.to_string());
                }
                301 | 302 | 307 | 308 => {
                    redirects += 1;
                    let next = response
                        .headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned)
                        .unwrap_or_default();
                    if redirects > MAX_REDIRECTS || !trusted_host(&next) {
                        return Err("the dashboard redirected to an unexpected address".to_owned());
                    }
                    url = next;
                }
                429 if !retried => {
                    // Rate limited: wait as long as asked, within reason, once.
                    retried = true;
                    let wait = response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(1)
                        .min(MAX_RETRY_WAIT);
                    std::thread::sleep(Duration::from_secs(wait));
                }
                401 | 403 => {
                    return Err(
                        "the dashboard refused the API key (wrong key, no access, or API access is off)"
                            .to_owned(),
                    );
                }
                404 => return Err("not found on the dashboard".to_owned()),
                429 => {
                    return Err(
                        "the dashboard is rate limiting requests; try again shortly".to_owned()
                    );
                }
                other => return Err(format!("the dashboard answered with status {other}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::trusted_host;

    #[test]
    fn only_meraki_hosts_get_the_key() {
        assert!(trusted_host("https://n123.meraki.com/api/v1/organizations"));
        assert!(trusted_host("https://api.meraki.com/api/v1/x"));
        assert!(trusted_host("https://api.meraki.cn:443/api/v1/x"));
        assert!(!trusted_host("https://evil.example/api"));
        assert!(!trusted_host("https://meraki.com.evil.example/api"));
        assert!(!trusted_host("https://notmeraki.com/api"));
        assert!(!trusted_host("http://api.meraki.com/api"));
    }
}
