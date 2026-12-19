use nosqlmap_module_api::{
    self as nosqlmap, Identifier, Requestable, async_trait,
    discovery::{
        DiscoveryInput, DiscoveryOutput, EntryPoint, EntryPointType,
        GenericResponse,
    },
    functions::{
        ExportedFunction as _, Requestable as _,
        http::{GetHttpClientFunction, GetHttpClientFunctionInput, Method},
    },
    rmp_serde,
};
use serde_json::Value;
use url::Url;

struct HttpAnalyzer {
    original_input: Option<DiscoveryInput>,
    external_functions: ExternalFunctions,
}

#[derive(Requestable)]
struct ExternalFunctions {
    get_client: GetHttpClientFunction,
}

impl HttpAnalyzer {
    fn extract_json_points(
        &self,
        value: &Value,
        current_path: Vec<String>,
        points: &mut Vec<EntryPoint>,
        input: &DiscoveryInput,
    ) {
        match value {
            Value::Object(map) => {
                for (key, val) in map {
                    let mut new_path = current_path.clone();
                    new_path.push(key.clone());
                    self.extract_json_points(val, new_path, points, input);
                }
            },
            Value::Array(arr) => {
                for (i, val) in arr.iter().enumerate() {
                    let mut new_path = current_path.clone();
                    new_path.push(i.to_string());
                    self.extract_json_points(val, new_path, points, input);
                }
            },
            _ => {
                points.push(EntryPoint {
                    provider: Identifier::from("http_analyzer"),
                    handle: points.len() as u64,
                    name: current_path.join(".").to_string(),
                    pt_type: EntryPointType::JsonField,
                    original_value: value.to_string().into_bytes(),
                    path: current_path.clone(),
                    level: input.level,
                    risk: input.risk,
                });

                if input.level >= 2 {
                    points.push(EntryPoint {
                        provider: Identifier::from("http_analyzer"),
                        handle: points.len() as u64,
                        name: format!("{}.obj", current_path.join(".")),
                        pt_type: EntryPointType::JsonField,
                        original_value: value.to_string().into_bytes(),
                        path: current_path.clone(),
                        level: input.level,
                        risk: input.risk,
                    });
                }
            },
        }
    }

    fn mutate_json(&self, root: &mut Value, path: &[String], payload: Value) {
        if path.is_empty() {
            return;
        }
        let key = &path[0];
        if path.len() == 1 {
            if let Some(obj) = root.as_object_mut() {
                obj.insert(key.clone(), payload);
            } else if let Some(arr) = root.as_array_mut()
                && let Ok(idx) = key.parse::<usize>()
                && idx < arr.len()
            {
                arr[idx] = payload;
            }
        } else {
            if let Some(obj) = root.as_object_mut() {
                if let Some(next) = obj.get_mut(key) {
                    self.mutate_json(next, &path[1..], payload);
                } else {
                    obj.insert(key.clone(), serde_json::json!({}));
                    if let Some(next) = obj.get_mut(key) {
                        self.mutate_json(next, &path[1..], payload);
                    }
                }
            } else if let Some(arr) = root.as_array_mut()
                && let Ok(idx) = key.parse::<usize>()
                && idx < arr.len()
            {
                self.mutate_json(&mut arr[idx], &path[1..], payload);
            }
        }
    }

    fn json_to_query_pairs(
        &self,
        prefix: &str,
        value: &Value,
        pairs: &mut Vec<(String, String)>,
    ) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    let new_prefix = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{}[{}]", prefix, k)
                    };
                    self.json_to_query_pairs(&new_prefix, v, pairs);
                }
            },
            Value::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    let new_prefix = format!("{}[{}]", prefix, i);
                    self.json_to_query_pairs(&new_prefix, v, pairs);
                }
            },
            _ => {
                pairs.push((
                    prefix.to_string(),
                    value.to_string().trim_matches('"').to_string(),
                ));
            },
        }
    }

    fn try_parse_json(&self, body: &[u8]) -> Option<Value> {
        if let Ok(v) = serde_json::from_slice::<Value>(body) {
            return Some(v);
        }
        let s = String::from_utf8_lossy(body).replace("'", "\"");
        serde_json::from_str::<Value>(&s).ok()
    }

    fn get_all_points(&self, input: &DiscoveryInput) -> Vec<EntryPoint> {
        let mut points = Vec::new();
        if let Ok(url) = Url::parse(&input.url) {
            for (name, val) in url.query_pairs() {
                points.push(EntryPoint {
                    provider: Identifier::from("http_analyzer"),
                    handle: points.len() as u64,
                    name: format!("{}", name),
                    pt_type: EntryPointType::UrlParameter,
                    original_value: val.as_bytes().to_vec(),
                    path: vec![name.to_string()],
                    level: input.level,
                    risk: input.risk,
                });

                points.push(EntryPoint {
                    provider: Identifier::from("http_analyzer"),
                    handle: points.len() as u64,
                    name: format!("{} (HPP)", name),
                    pt_type: EntryPointType::UrlParameter,
                    original_value: val.as_bytes().to_vec(),
                    path: vec![format!("{}__HPP__", name)],
                    level: input.level,
                    risk: input.risk,
                });
            }
            if url.query().is_some() {
                points.push(EntryPoint {
                    provider: Identifier::from("http_analyzer"),
                    handle: points.len() as u64,
                    name: "Whole Query String".to_string(),
                    pt_type: EntryPointType::UrlParameter,
                    original_value: url.query().unwrap().as_bytes().to_vec(),
                    path: vec!["__NOSQLMAP_WHOLE_QUERY__".to_string()],
                    level: input.level,
                    risk: input.risk,
                });
            }
        }
        if let Some(body) = &input.body {
            if let Some(json_val) = self.try_parse_json(body) {
                self.extract_json_points(
                    &json_val,
                    Vec::new(),
                    &mut points,
                    input,
                );

                if let Value::Object(map) = &json_val {
                    for key in map.keys() {
                        points.push(EntryPoint {
                            provider: Identifier::from("http_analyzer"),
                            handle: points.len() as u64,
                            name: format!("{} (Type Juggling)", key),
                            pt_type: EntryPointType::JsonField,
                            original_value: "nosqlmap_type_juggle"
                                .as_bytes()
                                .to_vec(),
                            path: vec![key.clone()],
                            level: input.level,
                            risk: input.risk,
                        });
                    }
                }

                points.push(EntryPoint {
                    provider: Identifier::from("http_analyzer"),
                    handle: points.len() as u64,
                    name: "Whole JSON Body".to_string(),
                    pt_type: EntryPointType::JsonField,
                    original_value: body.clone(),
                    path: vec!["__NOSQLMAP_WHOLE_BODY__".to_string()],
                    level: input.level,
                    risk: input.risk,
                });
            } else {
                for (name, val) in form_urlencoded::parse(body) {
                    points.push(EntryPoint {
                        provider: Identifier::from("http_analyzer"),

                        handle: points.len() as u64,
                        name: format!("{}", name),
                        pt_type: EntryPointType::FormParameter,
                        original_value: val.as_bytes().to_vec(),
                        path: vec![name.to_string()],
                        level: input.level,
                        risk: input.risk,
                    });
                }
                if !body.is_empty() {
                    points.push(EntryPoint {
                        provider: Identifier::from("http_analyzer"),
                        handle: points.len() as u64,
                        name: "Whole Form Body".to_string(),
                        pt_type: EntryPointType::FormParameter,
                        original_value: body.clone(),
                        path: vec!["__NOSQLMAP_WHOLE_BODY__".to_string()],
                        level: input.level,
                        risk: input.risk,
                    });
                }
            }
        }
        points
    }
}

#[async_trait]
impl nosqlmap::Module for HttpAnalyzer {
    async fn new() -> Self {
        Self {
            original_input: None,
            external_functions: ExternalFunctions::request().await,
        }
    }

    async fn handle_discovery(
        &mut self,
        input: DiscoveryInput,
    ) -> nosqlmap::Result {
        self.original_input = Some(input.clone());
        let points = self.get_all_points(&input);
        Ok(rmp_serde::to_vec(&DiscoveryOutput {
            entry_points: points,
        })
        .unwrap())
    }

    async fn handle_injection(
        &mut self,
        handle: u64,
        payload: Vec<u8>,
    ) -> nosqlmap::Result {
        let input = self
            .original_input
            .as_ref()
            .ok_or_else(|| rmp_serde::to_vec("No input context").unwrap())?;
        let points = self.get_all_points(input);
        let ep = points
            .get(handle as usize)
            .ok_or_else(|| rmp_serde::to_vec("Invalid handle").unwrap())?;

        let (final_url, final_body, final_headers) = match ep.pt_type {
            EntryPointType::UrlParameter => {
                let mut url_obj = Url::parse(&input.url).unwrap();

                if ep.path[0] == "__NOSQLMAP_WHOLE_QUERY__" {
                    url_obj.set_query(Some(&String::from_utf8_lossy(&payload)));
                    (
                        url_obj.to_string(),
                        input.body.clone().unwrap_or_default(),
                        input.headers.clone(),
                    )
                } else {
                    let mut params: Vec<(String, String)> = Vec::new();
                    let is_hpp = ep.path[0].ends_with("__HPP__");
                    let target_param = if is_hpp {
                        ep.path[0].replace("__HPP__", "")
                    } else {
                        ep.path[0].clone()
                    };

                    for (k, v) in url_obj.query_pairs() {
                        if k != target_param || is_hpp {
                            params.push((k.into_owned(), v.into_owned()));
                        }
                    }

                    let payload_json =
                        serde_json::from_slice::<Value>(&payload)
                            .unwrap_or_else(|_| {
                                Value::String(
                                    String::from_utf8_lossy(&payload)
                                        .to_string(),
                                )
                            });

                    self.json_to_query_pairs(
                        &target_param,
                        &payload_json,
                        &mut params,
                    );

                    url_obj.set_query(None);
                    for (k, v) in params {
                        url_obj.query_pairs_mut().append_pair(&k, &v);
                    }
                    (
                        url_obj.to_string(),
                        input.body.clone().unwrap_or_default(),
                        input.headers.clone(),
                    )
                }
            },
            EntryPointType::JsonField => {
                let mut headers = input.headers.clone();
                headers.insert(
                    "Content-Type".to_string(),
                    "application/json".to_string(),
                );
                let body = if ep.path[0] == "__NOSQLMAP_WHOLE_BODY__" {
                    payload
                } else {
                    let mut json_val = self
                        .try_parse_json(input.body.as_ref().unwrap())
                        .unwrap();
                    let payload_json =
                        serde_json::from_slice::<Value>(&payload)
                            .unwrap_or_else(|_| {
                                Value::String(
                                    String::from_utf8_lossy(&payload)
                                        .to_string(),
                                )
                            });

                    if ep.name.contains("(Type Juggling)") {
                        if let Value::Object(ref mut map) = json_val {
                            map.insert(ep.path[0].clone(), payload_json);
                        }
                    } else {
                        self.mutate_json(&mut json_val, &ep.path, payload_json);
                    }
                    serde_json::to_vec(&json_val).unwrap()
                };
                (input.url.clone(), body, headers)
            },
            EntryPointType::FormParameter => {
                let mut headers = input.headers.clone();
                headers.insert(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                );
                let mut params: Vec<(String, String)> = Vec::new();
                for (k, v) in form_urlencoded::parse(
                    &input.body.clone().unwrap_or_default(),
                ) {
                    if k != ep.path[0] {
                        params.push((k.into_owned(), v.into_owned()));
                    }
                }
                let payload_json = serde_json::from_slice::<Value>(&payload)
                    .unwrap_or_else(|_| {
                        Value::String(
                            String::from_utf8_lossy(&payload).to_string(),
                        )
                    });
                self.json_to_query_pairs(
                    &ep.path[0],
                    &payload_json,
                    &mut params,
                );
                let mut serializer =
                    form_urlencoded::Serializer::new(String::new());
                for (k, v) in params {
                    serializer.append_pair(&k, &v);
                }
                (input.url.clone(), serializer.finish().into_bytes(), headers)
            },
            _ => (
                input.url.clone(),
                input.body.clone().unwrap_or_default(),
                input.headers.clone(),
            ),
        };

        let method = match input.method.as_str() {
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "DELETE" => Method::DELETE,
            _ => Method::GET,
        };
        let client_output = self
            .external_functions
            .get_client
            .call(GetHttpClientFunctionInput {})
            .await
            .unwrap();
        let client = client_output.client;
        let response = client
            .execute(method, &final_url, final_headers, final_body)
            .await
            .map_err(|e| rmp_serde::to_vec(&format!("{:?}", e)).unwrap())?;
        client.close().await;

        Ok(rmp_serde::to_vec(&GenericResponse {
            status: response.status,
            body: response.body,
            headers: response.headers,
            duration_ms: response.duration_ms,
        })
        .unwrap())
    }

    async fn handle_generate_repro(
        &mut self,
        _handle: u64,
        payload: Vec<u8>,
    ) -> std::result::Result<String, Vec<u8>> {
        let input = self
            .original_input
            .as_ref()
            .ok_or_else(|| rmp_serde::to_vec("No input").unwrap())?;
        Ok(format!(
            "curl -X {} '{}' --data '{}'",
            input.method,
            input.url,
            String::from_utf8_lossy(&payload)
        ))
    }
}

use nosqlmap_module_api::manifest::{Exports, Manifest, Metadata};

nosqlmap::register_module!(
    HttpAnalyzer,
    manifest = Manifest {
        produces: &[nosqlmap::report::HTTP_ENTRY_POINTS_PROTOCOL],
        exports: Exports {
            functions: &[nosqlmap::discovery::INJECTION_FUNCTION]
        },
        ..Manifest::new(Metadata {
            capabilities: &["network"],
            can_discover: true,
            ..Metadata::new("HTTP Protocol Analyzer")
        })
    },
);
