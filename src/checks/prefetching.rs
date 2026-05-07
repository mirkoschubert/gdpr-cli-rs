use super::types::{CheckInput, PrefetchingCheck};
use std::collections::BTreeSet;
use url::Url;

pub fn evaluate(input: &CheckInput<'_>) -> PrefetchingCheck {
    let mut dns_hosts = BTreeSet::new();
    let mut preconnect_hosts = BTreeSet::new();
    let mut prefetch_urls = BTreeSet::new();

    for ev in input.evidence {
        match ev.kind.as_str() {
            "dns_prefetch" => {
                if let Ok(url) = Url::parse(&ev.url)
                    && let Some(host) = url.host_str()
                {
                    dns_hosts.insert(host.to_string());
                }
            }
            "preconnect" => {
                if let Ok(url) = Url::parse(&ev.url)
                    && let Some(host) = url.host_str()
                {
                    preconnect_hosts.insert(host.to_string());
                }
            }
            "prefetch" => {
                prefetch_urls.insert(ev.url.clone());
            }
            _ => {}
        }
    }

    PrefetchingCheck {
        dns_prefetch_hosts: dns_hosts.into_iter().collect(),
        preconnect_hosts: preconnect_hosts.into_iter().collect(),
        prefetch_urls: prefetch_urls.into_iter().collect(),
    }
}
