use serde::Serialize;

use crate::manifest::Identifier;

pub type Result = core::result::Result<Vec<u8>, Vec<u8>>;

pub trait ResultExt {
    fn serialize(self) -> Result;
    fn unknown_function(function: Identifier) -> Result;
}

impl<T, E> ResultExt for core::result::Result<T, E>
where
    T: Serialize + Sized,
    E: Serialize + Sized,
{
    fn serialize(self) -> Result
    where
        T: Serialize + Sized,
        E: Serialize + Sized,
    {
        self.as_ref()
            .map(|o| rmp_serde::to_vec(o).unwrap())
            .map_err(|e| rmp_serde::to_vec(e).unwrap())
    }

    fn unknown_function(function: Identifier) -> Result {
        Err::<(), String>(format!("unknown function: \"{function}\""))
            .serialize()
    }
}
