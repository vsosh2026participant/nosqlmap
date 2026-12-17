use core::fmt;
use std::convert::Infallible;

use serde::{Deserialize, Deserializer, Serialize};

#[derive(
    Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy, Serialize,
)]
#[serde(transparent)]
pub struct Identifier(pub &'static str);

type ConversionError = Infallible;

impl Identifier {
    pub fn validate(&self) -> Result<(), ConversionError> {
        Ok(())
    }
}

impl From<&'static str> for Identifier {
    fn from(value: &'static str) -> Self {
        let this = Self(value);
        this.validate().ok();
        this
    }
}

impl From<String> for Identifier {
    fn from(value: String) -> Self {
        let this = Self(value.leak());
        this.validate().ok();
        this
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for Identifier {
    fn as_ref(&self) -> &str {
        self.0
    }
}

impl<'de> Deserialize<'de> for Identifier {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ident = String::deserialize(deserializer)?;
        Ok(Identifier::from(ident))
    }
}
