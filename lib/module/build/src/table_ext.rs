use toml::Table;

pub trait TableExt {
    fn get_table(&self, table_name: &str) -> &Table;
}

impl TableExt for Table {
    fn get_table(&self, table_name: &str) -> &Table {
        self.get(table_name).unwrap().as_table().unwrap()
    }
}
