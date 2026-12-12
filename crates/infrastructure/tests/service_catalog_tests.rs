use ferrous_dns_application::ports::ServiceCatalogPort;
use ferrous_dns_domain::ServiceDefinition;
use ferrous_dns_infrastructure::service_catalog::{CompositeServiceCatalog, ServiceCatalog};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

fn custom(id: &str) -> ServiceDefinition {
    ServiceDefinition {
        id: Arc::from(id),
        name: Arc::from(id),
        category_id: Arc::from("custom"),
        category_name: Arc::from("Custom"),
        icon_svg: Arc::from(""),
        rules: vec![Arc::from(format!("||{id}.example^").as_str())],
        is_custom: true,
    }
}

#[test]
fn test_get_by_id_never_returns_a_different_service_during_reload() {
    let catalog = Arc::new(CompositeServiceCatalog::new(
        ServiceCatalog::load().unwrap(),
    ));
    let (a, b) = (custom("custom-a"), custom("custom-b"));
    catalog.reload_custom(vec![a.clone(), b.clone()]);

    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let catalog = Arc::clone(&catalog);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut flip = false;
            while !stop.load(Ordering::Relaxed) {
                // Same services, swapped positions: a stale index points at the other one.
                let list = if flip {
                    vec![a.clone(), b.clone()]
                } else {
                    vec![b.clone(), a.clone()]
                };
                catalog.reload_custom(list);
                flip = !flip;
            }
        })
    };

    let mut mismatches = 0u32;
    for _ in 0..200_000 {
        match catalog.get_by_id("custom-a") {
            Some(def) if &*def.id == "custom-a" => {}
            _ => mismatches += 1,
        }
    }
    stop.store(true, Ordering::Relaxed);
    writer.join().expect("writer thread");

    assert_eq!(mismatches, 0, "lookups returned the wrong service or none");
}

#[test]
fn test_static_service_wins_over_custom_with_same_id() {
    let static_catalog = ServiceCatalog::load().unwrap();
    let builtin = static_catalog.all()[0].clone();
    let catalog = CompositeServiceCatalog::new(static_catalog);
    catalog.reload_custom(vec![custom(&builtin.id)]);

    let found = catalog.get_by_id(&builtin.id).expect("builtin present");
    assert!(!found.is_custom);
}

#[test]
fn test_reload_custom_replaces_previous_custom_services() {
    let catalog = CompositeServiceCatalog::new(ServiceCatalog::load().unwrap());
    catalog.reload_custom(vec![custom("custom-old")]);
    catalog.reload_custom(vec![custom("custom-new")]);

    assert!(catalog.get_by_id("custom-old").is_none());
    assert!(catalog.get_by_id("custom-new").is_some());
    let customs: Vec<_> = catalog.all().into_iter().filter(|s| s.is_custom).collect();
    assert_eq!(customs.len(), 1);
    assert_eq!(&*customs[0].id, "custom-new");
}

#[test]
fn test_normalize_rule_gives_the_names_each_rule_form_covers() {
    let cases: [(&str, &[&str]); 12] = [
        ("||example.com^", &["example.com", "*.example.com"]),
        ("||example.com", &["example.com", "*.example.com"]),
        ("||*.example.com^", &["*.example.com"]),
        ("|host.example.com^", &["host.example.com"]),
        (
            "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;",
            &["mask.icloud.com", "*.mask.icloud.com"],
        ),
        ("||amazonaws.com^$dnstype=~CNAME", &[]),
        ("||qq.com^$denyallow=wx.qq.com|weixin.qq.com", &[]),
        ("||example.com^$dnsrewrite=NXDOMAIN;;,important", &[]),
        ("||awsdns-*.com^", &[]),
        ("/_spotify-connect._tcp.local/", &[]),
        ("*vod-adaptive.akamaized.net^", &[]),
        ("! comment", &[]),
    ];
    for (rule, expected) in cases {
        assert_eq!(ServiceCatalog::normalize_rule(rule), expected, "{rule}");
    }
}

#[test]
fn test_a_custom_service_blocks_its_domains_as_typed() {
    let catalog = CompositeServiceCatalog::new(ServiceCatalog::load().unwrap());
    catalog.reload_custom(vec![custom("custom-shop")]);

    assert_eq!(
        catalog.normalized_rules_for("custom-shop"),
        ["custom-shop.example"],
        "a typed name stays exact, as in Managed Domains"
    );
}

/// Custom domains are not validated, and a `*shop.test` typed before this
/// release blocked `*.shop.test`; reading it as anything else would unblock
/// it at the next start.
#[test]
fn test_a_custom_service_wildcard_without_a_dot_keeps_its_meaning() {
    let catalog = CompositeServiceCatalog::new(ServiceCatalog::load().unwrap());
    let mut shop = custom("custom-shop");
    shop.rules = vec![Arc::from("||*shop.example^"), Arc::from("||*.cdn.example^")];
    catalog.reload_custom(vec![shop]);

    assert_eq!(
        catalog.normalized_rules_for("custom-shop"),
        ["*.shop.example", "*.cdn.example"]
    );
}

#[test]
fn test_service_ids_are_unique() {
    let catalog = ServiceCatalog::load().unwrap();
    let mut seen = HashSet::new();
    for service in catalog.all() {
        assert!(seen.insert(&service.id), "duplicate id {}", service.id);
    }
}

/// A rule the normalizer drops blocks nothing, so only the forms a managed
/// domain cannot express may be dropped: the `$denyallow` and `$dnstype`
/// modifiers, a `*` inside a label, a regex. A typo (`||slack-files.com ^`)
/// or another modifier must fail here instead of shipping inert.
#[test]
fn test_only_inexpressible_catalog_rules_block_nothing() {
    let catalog = ServiceCatalog::load().unwrap();
    let inexpressible = |rule: &str| {
        let name = rule.trim_start_matches('|').trim_end_matches('^');
        let modifier = rule.split_once('$').map(|(_, modifier)| modifier);
        modifier.is_some_and(|m| m.starts_with("denyallow=") || m.starts_with("dnstype="))
            || (modifier.is_none()
                && (rule.starts_with('/') || name.trim_start_matches("*.").contains('*')))
    };
    let unexpected: Vec<String> = catalog
        .all()
        .iter()
        .flat_map(|service| {
            service
                .rules
                .iter()
                .filter(|rule| ServiceCatalog::normalize_rule(rule).is_empty())
                .filter(|rule| !inexpressible(rule))
                .map(move |rule| format!("{}: {rule}", service.id))
        })
        .collect();

    assert!(unexpected.is_empty(), "{unexpected:#?}");
}
