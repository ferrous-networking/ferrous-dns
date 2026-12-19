//! Every UI language but English is one catalog file in `web/static/i18n`, and
//! pages load them all as `/static/i18n/catalogs.js`. A catalog left out of
//! that script never reaches the language selector; checked against the real
//! binary.

mod server_process;

use server_process::{http_get, TestConfig};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const CATALOG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/static/i18n");

#[test]
fn test_catalogs_script_serves_every_catalog_file() {
    let config = TestConfig::new();
    let _server = config.start();
    let web = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.web_port);

    let (status, script) = http_get(web, "/static/i18n/catalogs.js");

    assert_eq!(status, 200);
    let mut catalogs = 0;
    for entry in fs::read_dir(CATALOG_DIR).unwrap() {
        let path = entry.unwrap().path();
        let catalog = fs::read_to_string(&path).unwrap();
        assert!(
            script.contains(&catalog),
            "{} is missing from /static/i18n/catalogs.js",
            path.display()
        );
        catalogs += 1;
    }
    assert!(catalogs > 0, "no catalog in {CATALOG_DIR}");
}
