use std::path::PathBuf;

use clap::{Args, Parser};
use url::Url;

#[derive(Parser, Debug, Clone)]
#[command(author, version, about = "NoSQL injection detection tool", long_about = None)]
pub struct Cli {
    #[command(flatten)]
    pub target: Target,

    #[command(flatten)]
    pub request: Request,

    #[command(flatten)]
    pub optimization: Optimization,

    #[command(flatten)]
    pub injection: Injection,

    #[command(flatten)]
    pub detection: Detection,

    #[command(flatten)]
    pub general: General,

    /// Config directory
    #[arg(short, long, env = "NOSQLMAP_CONFIG")]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct Target {
    /// Target URL (e.g. "http://www.site.com/search?id=1")
    #[arg(short, long, help_heading = "Target", value_parser = validate_url)]
    pub url: Option<String>,

    /// Load HTTP request from a file
    #[arg(short, long, help_heading = "Target", value_parser = validate_file_exists)]
    pub request_file: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub struct Request {
    /// HTTP method (GET, POST, etc.)
    #[arg(short = 'X', long, default_value = "GET", help_heading = "Request")]
    pub method: String,

    /// Data string to be sent through POST (e.g. "id=1")
    #[arg(long, help_heading = "Request")]
    pub data: Option<String>,

    /// HTTP Cookie header value
    #[arg(long, help_heading = "Request")]
    pub cookie: Option<String>,

    /// HTTP User-Agent header value
    #[arg(short = 'A', long, help_heading = "Request")]
    pub user_agent: Option<String>,

    /// Use randomly selected HTTP User-Agent header value
    #[arg(long, help_heading = "Request")]
    pub random_agent: bool,

    /// Extra header (e.g. "X-Forwarded-For: 127.0.0.1")
    #[arg(short = 'H', long, help_heading = "Request")]
    pub header: Vec<String>,

    /// Use a proxy to connect to the target URL
    #[arg(long, help_heading = "Request")]
    pub proxy: Option<String>,

    /// Ignore (problematic) HTTP error code(s) (e.g. 401)
    #[arg(long, value_delimiter = ',', help_heading = "Request")]
    pub ignore_code: Vec<u16>,

    /// Seconds to wait before timeout connection
    #[arg(long, default_value_t = 30, help_heading = "Request")]
    pub timeout: u64,

    /// Retries when the connection timeouts
    #[arg(long, default_value_t = 3, help_heading = "Request")]
    pub retries: u8,

    /// Delay in seconds between each HTTP request
    #[arg(long, help_heading = "Request", value_parser = validate_non_negative_f64)]
    pub delay: Option<f64>,
}

#[derive(Args, Debug, Clone)]
pub struct Optimization {
    /// Max number of concurrent HTTP(s) requests (default: number of cores)
    #[arg(long, help_heading = "Optimization", value_parser = validate_threads)]
    pub threads: Option<usize>,
}

#[derive(Args, Debug, Clone)]
pub struct Injection {
    /// Testable parameter(s)
    #[arg(short, help_heading = "Injection")]
    pub parameter: Option<String>,

    /// Force back-end DBMS to provided value
    #[arg(long, help_heading = "Injection")]
    pub dbms: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct Detection {
    /// Level of tests to perform (1-5)
    #[arg(long, default_value_t = 1, help_heading = "Detection", value_parser = clap::value_parser!(u8).range(1..=5))]
    pub level: u8,

    /// Risk of tests to perform (1-3)
    #[arg(long, default_value_t = 1, help_heading = "Detection", value_parser = clap::value_parser!(u8).range(1..=3))]
    pub risk: u8,
}

#[derive(Args, Debug, Clone)]
pub struct General {
    /// Use defaults for scan prompts. New module permissions still require approval.
    #[arg(long, help_heading = "General")]
    pub batch: bool,

    /// Flush session files for current target
    #[arg(long, help_heading = "General")]
    pub flush_session: bool,

    /// Ignore query results stored in session file
    #[arg(long, help_heading = "General")]
    pub fresh_queries: bool,

    /// Custom output directory path
    #[arg(long, help_heading = "General")]
    pub output_dir: Option<PathBuf>,
}

fn validate_url(s: &str) -> Result<String, String> {
    match Url::parse(s) {
        Ok(_) => Ok(s.to_string()),
        Err(_) => Err(format!(
            "'{}' is not a valid URL (must include protocol, e.g. http://)",
            s
        )),
    }
}

fn validate_file_exists(s: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(s);
    if path.exists() {
        Ok(path)
    } else {
        Err(format!("file '{}' does not exist", s))
    }
}

fn validate_threads(s: &str) -> Result<usize, String> {
    let t: usize = s
        .parse()
        .map_err(|_| "threads must be a positive integer")?;
    if t > 0 {
        Ok(t)
    } else {
        Err("threads must be at least 1".to_string())
    }
}

fn validate_non_negative_f64(s: &str) -> Result<f64, String> {
    let d: f64 = s.parse().map_err(|_| "delay must be a number")?;
    if d >= 0.0 {
        Ok(d)
    } else {
        Err("delay cannot be negative".to_string())
    }
}

pub trait EntryPointExt {
    fn pt_type_str(&self) -> &'static str;
}
