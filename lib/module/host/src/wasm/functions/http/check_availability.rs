use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::time::sleep;
use tracing::info;

pub async fn check_availability(
    url: &str,
    method: &str,
    _ignore_codes: &[u16],
    timeout_secs: u64,
    retries: u8,
    user_agent: String,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(user_agent)
        .build()?;

    let method = match method.to_uppercase().as_str() {
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        "HEAD" => reqwest::Method::HEAD,
        _ => reqwest::Method::GET,
    };

    let mut last_error = String::new();

    for i in 1..=retries {
        info!(
            "testing connection to the target URL (attempt {}/{})",
            i, retries
        );
        match client.request(method.clone(), url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                info!("target URL is responsive (status {})", status);
                return Ok(());
            },
            Err(e) => {
                last_error = e.to_string();
            },
        }
        if i < retries {
            sleep(Duration::from_secs(2)).await;
        }
    }

    Err(anyhow!("{}", last_error))
}
