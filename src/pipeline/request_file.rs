use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::{Result, anyhow};

pub struct ParsedRequest {
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
}

pub fn parse_request_file(path: &PathBuf) -> Result<ParsedRequest> {
    let content = fs::read_to_string(path)?;
    let mut lines = content.lines();

    let first_line =
        lines.next().ok_or_else(|| anyhow!("Empty request file"))?;
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(anyhow!("Invalid first line: {}", first_line));
    }
    let method = parts[0].to_string();
    let path_str = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut host = String::new();
    let mut is_body = false;
    let mut body_lines = Vec::new();

    for line in lines {
        if is_body {
            body_lines.push(line);
            continue;
        }

        if line.is_empty() {
            is_body = true;
            continue;
        }

        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.to_lowercase() == "host" {
                host = val.clone();
            }
            headers.insert(key, val);
        }
    }

    if host.is_empty() {
        return Err(anyhow!("Missing Host header in request file"));
    }

    let url = if host.starts_with("http") {
        format!("{}{}", host, path_str)
    } else {
        format!("http://{}{}", host, path_str)
    };

    let body = if !body_lines.is_empty() {
        Some(body_lines.join("\n"))
    } else {
        None
    };

    Ok(ParsedRequest {
        method,
        url,
        headers,
        body,
    })
}
