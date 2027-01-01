use ferrous_dns_domain::config::{DatabaseBackend, url_without_password};
use ferrous_dns_domain::{Config, DomainError};

fn valid_config() -> Config {
    let mut config = Config::default();
    config.dns.upstream_servers = vec!["1.1.1.1:53".to_string()];
    config
}

fn postgres(url: Option<&str>, migrations_url: Option<&str>) -> Config {
    let mut config = valid_config();
    config.database.backend = DatabaseBackend::Postgres;
    config.database.url = url.map(str::to_string);
    config.database.migrations_url = migrations_url.map(str::to_string);
    config
}

/// Every table a config file needs, ending in an open `[database]`.
const MINIMAL_TOML: &str = r#"
[server]
dns_port = 53
web_port = 8080
bind_address = "0.0.0.0"

[dns]
upstream_servers = ["1.1.1.1:53"]

[blocking]
enabled = true

[logging]
level = "info"

[database]
"#;

fn validation_message(config: &Config) -> String {
    match config.validate() {
        Err(DomainError::ConfigError(message)) => message,
        other => panic!("expected a configuration error, got {other:?}"),
    }
}

#[test]
fn test_backend_defaults_to_sqlite() {
    let config: Config =
        toml::from_str(&format!("{MINIMAL_TOML}path = \"/data/ferrous-dns.db\"\n")).unwrap();

    assert_eq!(config.database.backend, DatabaseBackend::Sqlite);
    assert_eq!(config.database.url, None);
    config.validate().unwrap();
}

#[test]
fn test_postgres_backend_reads_from_toml() {
    let config: Config = toml::from_str(&format!(
        "{MINIMAL_TOML}backend = \"postgres\"
url = \"postgres://ferrous@pgbouncer:6432/ferrous\"
migrations_url = \"postgres://ferrous@db:5432/ferrous\"
"
    ))
    .unwrap();

    assert_eq!(config.database.backend, DatabaseBackend::Postgres);
    config.validate().unwrap();
}

#[test]
fn test_postgres_requires_url() {
    assert!(validation_message(&postgres(None, None)).contains("database.url is required"));
}

#[test]
fn test_postgres_url_scheme_validated() {
    assert!(
        validation_message(&postgres(Some("mysql://db/ferrous"), None)).contains("database.url")
    );
    assert!(
        validation_message(&postgres(
            Some("postgres://db/ferrous"),
            Some("sqlite:/data/ferrous.db")
        ))
        .contains("database.migrations_url")
    );
    postgres(Some("postgresql://db/ferrous"), None)
        .validate()
        .unwrap();
}

#[test]
fn test_migrations_url_optional() {
    postgres(Some("postgres://ferrous@db/ferrous"), None)
        .validate()
        .unwrap();
}

#[test]
fn test_sqlite_ignores_a_leftover_url() {
    let mut config = valid_config();
    config.database.url = Some("not a url".to_string());
    config.validate().unwrap();
}

#[test]
fn test_url_without_password_keeps_everything_else() {
    for (url, shown) in [
        (
            "postgres://ferrous:s3cret@db:5432/ferrous?sslmode=require",
            "postgres://ferrous@db:5432/ferrous?sslmode=require",
        ),
        (
            "postgres://ferrous@db/ferrous",
            "postgres://ferrous@db/ferrous",
        ),
        ("postgres://db/ferrous", "postgres://db/ferrous"),
        (
            "postgresql://user:p%40ss@[::1]:5432/db",
            "postgresql://user@[::1]:5432/db",
        ),
        // sqlx also takes the password from the query string.
        (
            "postgres://ferrous@db:5432/ferrous?password=s3cret&sslmode=disable",
            "postgres://ferrous@db:5432/ferrous?sslmode=disable",
        ),
        (
            "postgres://ferrous@db/ferrous?sslmode=require&password=s3cret",
            "postgres://ferrous@db/ferrous?sslmode=require",
        ),
        (
            "postgres://ferrous:a@db/ferrous?password=b",
            "postgres://ferrous@db/ferrous",
        ),
    ] {
        assert_eq!(url_without_password(url), shown, "{url}");
    }
}

#[test]
fn test_url_without_password_hides_a_password_with_reserved_characters() {
    for url in [
        "postgres://ferrous:pa?ss@db:5432/ferrous",
        "postgres://ferrous:pa#ss@db:5432/ferrous",
        "postgres://ferrous:pa/ss@db:5432/ferrous",
    ] {
        assert_eq!(
            url_without_password(url),
            "postgres://ferrous@db:5432/ferrous",
            "{url}"
        );
    }
}
