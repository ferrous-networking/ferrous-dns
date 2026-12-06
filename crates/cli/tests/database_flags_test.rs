//! The database tools of the binary: the SQLite-only flags refuse a PostgreSQL
//! config, `migrate-database` migrates and exits, and `copy-database` checks its
//! two ends before touching either.

mod server_process;

use server_process::TestConfig;
use std::fs;
use std::process::{Command, Output};

/// The config's `[database]` table, pointed at a PostgreSQL server that is not there.
fn postgres_config() -> TestConfig {
    let config = TestConfig::new();
    let toml = fs::read_to_string(&config.path).unwrap().replace(
        "[database]\n",
        "[database]\nbackend = \"postgres\"\nurl = \"postgres://ferrous@127.0.0.1:1/ferrous\"\n",
    );
    fs::write(&config.path, toml).unwrap();
    config
}

fn run(mut command: Command) -> (bool, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().unwrap();
    let mut text = String::from_utf8_lossy(&stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&stderr));
    (status.success(), text)
}

fn applied_migrations(path: &std::path::Path) -> i64 {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite:{}", path.display()))
            .await
            .unwrap();
        let n = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    })
}

#[test]
fn test_compact_database_refused_under_postgres() {
    let config = postgres_config();
    let mut command = config.command();
    command.arg("--compact-database");

    let (ok, output) = run(command);

    assert!(!ok, "{output}");
    assert!(
        output.contains("--compact-database works on a SQLite file"),
        "{output}"
    );
}

#[test]
fn test_backup_database_refused_under_postgres() {
    let config = postgres_config();
    let mut command = config.command();
    command
        .arg("--backup-database")
        .arg(config.dir.path().join("backup.db"));

    let (ok, output) = run(command);

    assert!(!ok, "{output}");
    assert!(
        output.contains("--backup-database works on a SQLite file"),
        "{output}"
    );
}

#[test]
fn test_migrate_database_creates_schema_and_exits() {
    let config = TestConfig::new();
    let mut command = config.command();
    command.arg("migrate-database");

    let (ok, output) = run(command);

    assert!(ok, "{output}");
    assert!(output.contains("Database migrated"), "{output}");
    let expected = fs::read_dir("../../migrations/sqlite")
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .is_ok_and(|e| e.path().extension().is_some_and(|ext| ext == "sql"))
        })
        .count() as i64;
    assert_eq!(
        applied_migrations(&config.dir.path().join("ferrous.db")),
        expected
    );
}

#[test]
fn test_migrate_database_url_overrides_config() {
    let config = TestConfig::new();
    let other = config.dir.path().join("other.db");
    let mut command = config.command();
    command
        .arg("migrate-database")
        .arg("--url")
        .arg(format!("sqlite:{}", other.display()));

    let (ok, output) = run(command);

    assert!(ok, "{output}");
    assert!(applied_migrations(&other) > 0);
    assert!(
        !config.dir.path().join("ferrous.db").exists(),
        "the configured database was left alone"
    );
}

#[test]
fn test_copy_database_requires_from_and_to() {
    let config = TestConfig::new();
    let mut command = config.command();
    command
        .arg("copy-database")
        .arg("--from")
        .arg("sqlite:a.db");

    let (ok, output) = run(command);

    assert!(!ok, "{output}");
    assert!(output.contains("--to <URL>"), "{output}");
}

#[test]
fn test_copy_database_refuses_same_backend() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferrous-dns"));
    command
        .args([
            "copy-database",
            "--from",
            "sqlite:a.db",
            "--to",
            "sqlite:b.db",
        ])
        .env("NO_COLOR", "1");

    let (ok, output) = run(command);

    assert!(!ok, "{output}");
    assert!(output.contains("between SQLite and PostgreSQL"), "{output}");
}

/// The Docker entrypoint puts `--config` and the other flags before the command.
#[test]
fn test_copy_database_accepts_top_level_flags_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ferrous-dns"));
    command
        .arg("--config")
        .arg(dir.path().join("missing.toml"))
        .args(["--log-level", "debug", "copy-database"])
        .args(["--from", "sqlite:a.db", "--to", "sqlite:b.db"])
        .current_dir(dir.path())
        .env("NO_COLOR", "1");

    let (ok, output) = run(command);

    assert!(!ok, "{output}");
    assert!(
        output.contains("between SQLite and PostgreSQL"),
        "the copy ran and checked its ends: {output}"
    );
}

/// The password comes from the environment, never from the config or the URL.
#[test]
fn test_password_env_applied_when_url_has_none() {
    let Ok(url) = std::env::var("FERROUS_TEST_POSTGRES_URL") else {
        assert!(
            std::env::var_os("FERROUS_TEST_POSTGRES_REQUIRED").is_none(),
            "FERROUS_TEST_POSTGRES_REQUIRED is set without FERROUS_TEST_POSTGRES_URL"
        );
        eprintln!("skipped: FERROUS_TEST_POSTGRES_URL is not set");
        return;
    };
    let authority = url.split("://").nth(1).unwrap();
    let (credentials, rest) = authority.split_once('@').unwrap();
    let (user, password) = credentials.split_once(':').unwrap();
    let without_password = format!("postgres://{user}@{rest}");
    let config = TestConfig::new();

    let migrate = |password: Option<&str>| {
        let mut command = config.command();
        command
            .arg("migrate-database")
            .arg("--url")
            .arg(&without_password)
            .env_remove("FERROUS_POSTGRES_DATABASE_PASSWORD");
        if let Some(password) = password {
            command.env("FERROUS_POSTGRES_DATABASE_PASSWORD", password);
        }
        run(command)
    };

    let (ok, output) = migrate(None);
    assert!(!ok, "no password, no login: {output}");
    let (ok, output) = migrate(Some(password));
    assert!(ok, "{output}");
    assert!(
        !output.contains(password),
        "the password reached the output"
    );
}
