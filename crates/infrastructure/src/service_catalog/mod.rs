mod composite;

pub use composite::CompositeServiceCatalog;

use ferrous_dns_domain::{DomainError, ManagedDomain, ServiceDefinition};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Deserialize)]
struct RawService {
    id: String,
    name: String,
    category_id: String,
    category_name: String,
    icon_svg: String,
    rules: Vec<String>,
}

/// Embedded service catalog loaded from catalog.json at compile time.
pub struct ServiceCatalog {
    services: Vec<ServiceDefinition>,
    by_id: HashMap<Arc<str>, usize>,
}

impl ServiceCatalog {
    pub fn load() -> Result<Self, DomainError> {
        let json = include_str!("catalog.json");
        let raw: Vec<RawService> = serde_json::from_str(json).map_err(|e| {
            DomainError::ConfigError(format!("embedded service catalog is invalid: {e}"))
        })?;

        let mut services = Vec::with_capacity(raw.len());
        let mut by_id = HashMap::with_capacity(raw.len());

        for (idx, r) in raw.into_iter().enumerate() {
            let id: Arc<str> = Arc::from(r.id.as_str());
            by_id.insert(Arc::clone(&id), idx);
            services.push(ServiceDefinition {
                id,
                name: Arc::from(r.name.as_str()),
                category_id: Arc::from(r.category_id.as_str()),
                category_name: Arc::from(r.category_name.as_str()),
                icon_svg: Arc::from(r.icon_svg.as_str()),
                rules: r.rules.iter().map(|s| Arc::from(s.as_str())).collect(),
                is_custom: false,
            });
        }

        Ok(Self { services, by_id })
    }

    pub fn get_by_id(&self, id: &str) -> Option<&ServiceDefinition> {
        self.by_id.get(id).map(|&idx| &self.services[idx])
    }

    pub fn all(&self) -> &[ServiceDefinition] {
        &self.services
    }

    pub fn categories(&self) -> Vec<(Arc<str>, Arc<str>)> {
        let mut seen = HashMap::new();
        for svc in &self.services {
            seen.entry(Arc::clone(&svc.category_id))
                .or_insert_with(|| Arc::clone(&svc.category_name));
        }
        let mut cats: Vec<_> = seen.into_iter().collect();
        cats.sort_by(|a, b| a.1.cmp(&b.1));
        cats
    }

    /// The managed domain patterns an AdGuard rule covers: `||x^` is `x` and
    /// every subdomain of it, `||*.x^` the subdomains only, `|x^` the name
    /// alone. A `$dnsrewrite=NXDOMAIN` rule blocks like its base rule, answered
    /// per `block_mode`. A rule no managed domain can express (any other
    /// modifier, a `*` inside a label, a regex) gives none.
    pub fn normalize_rule(rule: &str) -> Vec<String> {
        let rule = rule.trim();
        let rule = match rule.split_once('$') {
            Some((base, modifiers)) if is_nxdomain_rewrite(modifiers) => base,
            Some(_) => return Vec::new(),
            None => rule,
        };
        let (pattern, with_subdomains) = match rule.strip_prefix("||") {
            Some(pattern) => (pattern, true),
            None => match rule.strip_prefix('|') {
                Some(pattern) => (pattern, false),
                None => return Vec::new(),
            },
        };
        let name = pattern.strip_suffix('^').unwrap_or(pattern);
        if ManagedDomain::validate_domain(name).is_err() {
            return Vec::new();
        }

        if name.starts_with("*.") || !with_subdomains {
            return vec![name.to_string()];
        }
        vec![name.to_string(), format!("*.{name}")]
    }
}

/// `dnsrewrite=NXDOMAIN;;`, the one modifier whose rule still blocks its name.
fn is_nxdomain_rewrite(modifiers: &str) -> bool {
    !modifiers.contains(',')
        && modifiers
            .strip_prefix("dnsrewrite=")
            .and_then(|value| value.split(';').next())
            .is_some_and(|rcode| rcode.eq_ignore_ascii_case("NXDOMAIN"))
}
