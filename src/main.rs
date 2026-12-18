mod cli;
mod logger;
mod pipeline;
mod report;
mod reproduce;
mod session;

use anyhow::{Result, anyhow};
use chrono::Local;
use clap::Parser;
use module_host::{ModuleHost, UserAgentPolicy};
use tracing::{error, info};

use crate::{
    cli::Cli, logger::*, pipeline::run_scan_pipeline, session::SessionManager,
};

fn main() -> Result<()> {
    init_logger();
    let mut args = Cli::parse();

    print_banner();
    print_disclaimer();

    if let Some(req_file) = &args.target.request_file {
        info!("parsing HTTP request from file: {}", req_file.display());
        let parsed = pipeline::request_file::parse_request_file(req_file)?;

        if args.target.url.is_none() {
            args.target.url = Some(parsed.url);
        }
        args.request.method = parsed.method;
        args.request.data = parsed.body;
        for (k, v) in parsed.headers {
            args.request.header.push(format!("{}: {}", k, v));
        }
    }

    if args.request.data.is_some() && args.request.method == "GET" {
        args.request.method = "POST".to_string();
    }

    let url = args
        .target
        .url
        .as_ref()
        .ok_or_else(|| anyhow!("Missing target URL. Use -u or -r"))?
        .clone();

    let threads = args.optimization.threads.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });

    info!(
        "setting up nosqlmap runtime with {} worker thread(s)",
        threads
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;

    rt.block_on(async { run_app(args, url).await })
}

async fn run_app(args: Cli, url: String) -> Result<()> {
    let config_dir = args.config.clone().unwrap_or_else(|| {
        dirs::config_dir()
            .expect("failed to get config directory")
            .join("nosqlmap")
    });

    let output_dir = args.general.output_dir.clone().unwrap_or_else(|| {
        dirs::data_local_dir()
            .expect("failed to get data directory")
            .join("nosqlmap")
    });

    let resume = !args.general.flush_session
        && !args.general.fresh_queries
        && args.request.data.is_none()
        && args.request.header.is_empty()
        && args.request.cookie.is_none()
        && args.request.user_agent.is_none()
        && !args.request.random_agent
        && args.detection.level == 1
        && args.detection.risk == 1;
    let mut session_mgr =
        SessionManager::init(&url, &args.request.method, &output_dir, resume)?;

    let user_agent_policy = if let Some(ua) = &args.request.user_agent {
        UserAgentPolicy::Custom(ua.clone())
    } else if args.request.random_agent {
        UserAgentPolicy::Random
    } else {
        UserAgentPolicy::Default
    };

    let host = ModuleHost::init(&config_dir, user_agent_policy).await;

    info!(
        "starting @ {} / {} /",
        Local::now().format("%H:%M:%S"),
        Local::now().format("%Y-%m-%d")
    );

    if let Err(e) = host
        .check_availability(
            &url,
            &args.request.method,
            &args.request.ignore_code,
            args.request.timeout,
            args.request.retries,
        )
        .await
    {
        error!("target URL is not stable or unreachable: {}", e);
        return Err(anyhow!(
            "Target unreachable after multiple retries. Aborting."
        ));
    }

    if args.request.data.is_some()
        && !args.general.batch
        && session_mgr.session.entry_points.is_empty()
        && !ask_user_confirm(
            "JSON data found in body. Do you want to process it?",
            true,
            args.general.batch,
        )
    {
        return Ok(());
    }

    run_scan_pipeline(&args, &host, &mut session_mgr, &output_dir).await?;

    Ok(())
}
