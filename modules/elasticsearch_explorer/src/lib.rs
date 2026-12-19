use nosqlmap_module_api::{
    self as nosqlmap, async_trait,
    discovery::{EntryPoint, Observation},
    rmp_serde,
    wit_helpers::execute_injection,
};

struct ElasticsearchExplorer;

#[async_trait]
impl nosqlmap::Module for ElasticsearchExplorer {
    async fn new() -> Self {
        Self
    }

    async fn handle_exploration(
        &mut self,
        target: EntryPoint,
    ) -> nosqlmap::Result {
        let mut observations = Vec::new();
        let baseline = execute_injection(
            &target.provider,
            target.handle,
            target.original_value.clone(),
        )
        .await
        .ok();

        let vectors = vec![
            (
                "ES Match All",
                serde_json::json!({"query": {"match_all": {}}}),
            ),
            (
                "ES Wildcard",
                serde_json::json!({"query": {"wildcard": {"user": "*"}}}),
            ),
        ];

        for (title, payload) in vectors {
            let p_bytes = serde_json::to_vec(&payload).unwrap();
            if let Ok(res) = execute_injection(
                &target.provider,
                target.handle,
                p_bytes.clone(),
            )
            .await
            {
                let body = String::from_utf8_lossy(&res.body).to_lowercase();

                let has_signature = (body.contains("hits")
                    && body.contains("total")
                    && body.contains("_shards"))
                    || body.contains("index_not_found_exception")
                    || body.contains("lucene_manager")
                    || body.contains("query_shard_exception");

                let is_different = baseline
                    .as_ref()
                    .map(|b| !res.is_similar_to(b))
                    .unwrap_or(true);

                if has_signature && is_different {
                    observations.push(Observation {
                        title: format!("Elasticsearch {}", title),
                        payload: String::from_utf8_lossy(&p_bytes).to_string(),
                        description: "Elasticsearch injection confirmed via structural JSON analysis and differential testing.".to_string(),
                        is_vulnerable: true,
                        evidence_true: Some(res.body),
                        evidence_false: baseline.as_ref().map(|b| b.body.clone()),
                    });
                }
            }
        }

        Ok(rmp_serde::to_vec(&observations).unwrap())
    }
}

use nosqlmap_module_api::manifest::{Manifest, Metadata};

nosqlmap::register_module!(
    ElasticsearchExplorer,
    manifest = Manifest {
        produces: &[nosqlmap::report::SCAN_OBSERVATIONS_PROTOCOL],
        ..Manifest::new(Metadata {
            can_explore: true,
            ..Metadata::new("Elasticsearch Vulnerability Explorer")
        })
    },
);
