//! Where the PostgreSQL password comes from: the URL when it carries one, in its user
//! info or its query string, and `FERROUS_POSTGRES_DATABASE_PASSWORD` otherwise.

#[path = "support/backend.rs"]
#[macro_use]
mod backend;

use ferrous_dns_infrastructure::persistence::postgres::connect_options;
use sqlx::{ConnectOptions, Connection};

/// The test server's URL split into the part before the user info's password, the
/// password, and the rest: `postgres://user`, `pw`, `@host:port/db`.
fn test_server() -> Option<(String, String, String)> {
    let url = backend::test_server_url()?;
    let (scheme, rest) = url.split_once("://").expect("a URL with a scheme");
    let (userinfo, host) = rest
        .split_once('@')
        .expect("the test URL carries its user and password");
    let (user, password) = userinfo
        .split_once(':')
        .expect("the test URL carries its password");
    Some((
        format!("{scheme}://{user}"),
        password.to_string(),
        format!("@{host}"),
    ))
}

async fn connects(url: &str, env_password: Option<&str>) -> bool {
    match connect_options(url, env_password).unwrap().connect().await {
        Ok(conn) => {
            conn.close().await.ok();
            true
        }
        Err(_) => false,
    }
}

#[tokio::test]
async fn test_an_empty_url_password_takes_the_environment_one() {
    let Some((user, password, host)) = test_server() else {
        return;
    };
    assert!(connects(&format!("{user}:{host}"), Some(&password)).await);
}

#[tokio::test]
async fn test_a_url_password_wins_over_the_environment() {
    let Some((user, password, host)) = test_server() else {
        return;
    };
    assert!(connects(&format!("{user}:{password}{host}"), Some("wrong")).await);
    assert!(connects(&format!("{user}{host}?password={password}"), Some("wrong")).await);
    assert!(connects(&format!("{user}{host}"), Some(&password)).await);
}
