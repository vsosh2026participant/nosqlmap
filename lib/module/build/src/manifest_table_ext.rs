use toml::{
    Value,
    map::{Entry, Map},
};

pub trait ManifestExt {
    fn populate_with(
        &mut self,
        key: &str,
        source: &Map<String, Value>,
        source_key: &str,
    ) -> &mut Self;
}

impl ManifestExt for Map<String, Value> {
    fn populate_with(
        &mut self,
        key: &str,
        source: &Map<String, Value>,
        source_key: &str,
    ) -> &mut Self {
        let mut parts = key.splitn(2, ".");

        if let (Some(table_name), Some(key)) = (parts.next(), parts.next()) {
            self.get_mut(table_name)
                .expect("NoSQLMap metadata should be set in Cargo.toml")
                .as_table_mut()
                .unwrap()
                .populate_with(key, source, source_key);

            return self;
        }

        if let Entry::Vacant(entry) = self.entry(key)
            && let Some(value) = source.get(source_key)
        {
            entry.insert(value.clone());
        }
        self
    }
}
