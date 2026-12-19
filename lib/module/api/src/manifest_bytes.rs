pub const MANIFEST_HEADER: &[u8] =
    &[0x95, nosqlmap_module::ModuleManifest::SCHEMA_VERSION];

pub type ManifestPart = (&'static [u8], Option<&'static str>, Option<u8>);

pub const fn manifest_len(groups: &[&[ManifestPart]]) -> usize {
    let mut group = 0;
    let mut len = 0;
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            let (literal, text, integer) = groups[group][index];
            len += literal.len();
            if let Some(text) = text {
                len += 5 + text.len();
            }
            if integer.is_some() {
                len += 2;
            }
            index += 1;
        }
        group += 1;
    }
    len
}

pub const fn encode_manifest<const N: usize>(
    groups: &[&[ManifestPart]],
) -> [u8; N] {
    let mut output = [0; N];
    let mut offset = 0;
    let mut group = 0;
    while group < groups.len() {
        let mut index = 0;
        while index < groups[group].len() {
            let (literal, text, integer) = groups[group][index];
            copy(&mut output, &mut offset, literal);
            if let Some(text) = text {
                assert!(text.len() <= u32::MAX as usize);
                copy(&mut output, &mut offset, &[0xdb]);
                copy(
                    &mut output,
                    &mut offset,
                    &(text.len() as u32).to_be_bytes(),
                );
                copy(&mut output, &mut offset, text.as_bytes());
            }
            if let Some(integer) = integer {
                copy(&mut output, &mut offset, &[0xcc, integer]);
            }
            index += 1;
        }
        group += 1;
    }
    assert!(offset == N);
    output
}

const fn copy(output: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let mut index = 0;
    while index < bytes.len() {
        output[*offset] = bytes[index];
        *offset += 1;
        index += 1;
    }
}
