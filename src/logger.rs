use colored::*;
use nosqlmap_module_api::discovery::EntryPointType;
use tracing_subscriber::{EnvFilter, FmtSubscriber};

use crate::cli::EntryPointExt;

pub fn init_logger() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    let subscriber = FmtSubscriber::builder()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(true)
        .finish();

    tracing::subscriber::set_global_default(subscriber)
        .expect("setting default subscriber failed");
}

pub fn print_banner() {
    println!(
        "{}",
        r#"
                ___
               __H__
 ___ ___ ___ ___[{]_____ ___ ___  {0.0.1}
|   | . |_ -| . [$]     | .'| . |
|_|_|___|___|_  [']_|_|_|__,|  _|
              |_|V...       |_|
"#
        .bright_red()
    );
}

pub fn print_disclaimer() {
    println!(
        "{}: Usage of nosqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program\n",
        "[!] legal disclaimer".bold().yellow()
    );
}

pub fn ask_user_confirm(prompt: &str, default: bool, batch: bool) -> bool {
    if batch {
        return default;
    }

    use dialoguer::{Confirm, theme::ColorfulTheme};
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(default)
        .interact()
        .unwrap_or(default)
}

impl EntryPointExt for nosqlmap_module_api::discovery::EntryPoint {
    fn pt_type_str(&self) -> &'static str {
        match self.pt_type {
            EntryPointType::UrlParameter => "GET",
            EntryPointType::JsonField => "JSON POST",
            EntryPointType::FormParameter => "POST",
            EntryPointType::Header => "Header",
        }
    }
}
