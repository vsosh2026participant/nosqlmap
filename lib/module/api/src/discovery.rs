use nosqlmap_module::manifest::Identifier;
use serde::{Deserialize, Serialize};

pub const INJECTION_FUNCTION: Identifier =
    Identifier("nosqlmap:injection");
pub const INJECTION_FUNCTION_NAME: &str =
    INJECTION_FUNCTION.0;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
)]
pub enum EntryPointType {
    UrlParameter,
    JsonField,
    FormParameter,
    Header,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryPoint {
    pub provider: Identifier,
    pub handle: u64,
    pub name: String,
    pub pt_type: EntryPointType,
    pub original_value: Vec<u8>,
    pub path: Vec<String>,
    pub level: u8,
    pub risk: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryInput {
    pub url: String,
    pub method: String,
    pub headers: std::collections::HashMap<String, String>,
    pub body: Option<Vec<u8>>,
    pub level: u8,
    pub risk: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryOutput {
    pub entry_points: Vec<EntryPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: std::collections::HashMap<String, String>,
    pub duration_ms: u64,
}

impl GenericResponse {
    pub fn is_similar_to(&self, other: &Self) -> bool {
        if self.status != other.status {
            return false;
        }

        let body1 = String::from_utf8_lossy(&self.body);
        let body2 = String::from_utf8_lossy(&other.body);

        if body1 == body2 {
            return true;
        }

        fn strip_dynamic(s: &str) -> String {
            let s = s.to_lowercase();
            let s = regex::Regex::new(
                r"\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}",
            )
            .unwrap()
            .replace_all(&s, "TIMESTAMP");
            let s = regex::Regex::new(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            )
            .unwrap()
            .replace_all(&s, "UUID");
            let s = regex::Regex::new(r"[a-z0-9]{32,}")
                .unwrap()
                .replace_all(&s, "TOKEN");
            s.into_owned()
        }

        let s1 = strip_dynamic(&body1);
        let s2 = strip_dynamic(&body2);

        if s1 == s2 {
            return true;
        }

        let triggers = [
            "success",
            "error",
            "invalid",
            "denied",
            "forbidden",
            "welcome",
            "admin",
            "root",
            "authenticated",
            "login",
            "password",
            "username",
            "email",
            "role",
            "token",
            "secret",
            "true",
            "false",
            "exists",
        ];

        for trigger in triggers {
            if s1.contains(trigger) != s2.contains(trigger)
            {
                return false;
            }
        }

        let error_signatures = [
            "mongoerror",
            "syntaxerror",
            "cast to objectid failed",
            "unknown operator",
            "bad value",
            "failed to parse",
            "exception",
            "stack trace",
        ];
        for sig in error_signatures {
            if s1.contains(sig) != s2.contains(sig) {
                return false;
            }
        }

        let len1 = s1.len() as f64;
        let len2 = s2.len() as f64;
        if len1 == 0.0 || len2 == 0.0 {
            return len1 == len2;
        }

        let diff = (len1 - len2).abs();

        (diff / len1.max(len2)) <= 0.05
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub title: String,
    pub payload: String,
    pub description: String,
    pub is_vulnerable: bool,
    pub evidence_true: Option<Vec<u8>>,
    pub evidence_false: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCase {
    pub title: String,
    pub payload: Vec<u8>,
    pub description: String,
}

impl TestCase {
    pub fn to_observation(
        &self,
        response: &GenericResponse,
        is_vulnerable: bool,
    ) -> Observation {
        Observation {
            title: self.title.clone(),
            payload: String::from_utf8_lossy(&self.payload)
                .to_string(),
            description: format!(
                "{} (Status: {})",
                self.description, response.status
            ),
            is_vulnerable,
            evidence_true: if is_vulnerable {
                Some(response.body.clone())
            } else {
                None
            },
            evidence_false: None,
        }
    }
}
