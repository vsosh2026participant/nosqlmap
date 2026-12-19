use crate::{
    API_VERSION, MANIFEST_HEADER,
    manifest::{Manifest, Protocol},
};

pub const fn const_manifest_len(
    id: &str,
    version: &str,
    manifest: &Manifest,
) -> usize {
    write::<0>(id, version, manifest).len
}

pub const fn encode_const_manifest<const N: usize>(
    id: &str,
    version: &str,
    manifest: &Manifest,
) -> [u8; N] {
    let encoded = write::<N>(id, version, manifest);
    assert!(encoded.len == N);
    encoded.bytes
}

const fn write<const N: usize>(
    id: &str,
    version: &str,
    manifest: &Manifest,
) -> Encoder<N> {
    assert!(
        !manifest.metadata.name.is_empty(),
        "manifest metadata requires a name"
    );
    assert!(
        manifest.dependencies.is_empty()
            && manifest.conflicts.is_empty(),
        "use an inline manifest for explicit dependency \
         or conflict version requirements"
    );
    assert!(
        manifest.metadata.repository.is_none(),
        "use an inline manifest to validate the \
         repository URL at build time"
    );

    let mut output = Encoder {
        bytes: [0; N],
        len: 0,
    };
    output.raw(MANIFEST_HEADER);
    output.string(id);
    output.string(version);
    output.string(API_VERSION);

    let metadata = &manifest.metadata;
    let has_exports =
        !manifest.exports.functions.is_empty();
    output.map(4 + has_exports as u8);
    output.string("metadata");
    output.map(
        4 + metadata.description.is_some() as u8
            + !metadata.authors.is_empty() as u8,
    );
    output.string("name");
    output.string(metadata.name);
    if let Some(description) = metadata.description {
        output.string("description");
        output.string(description);
    }
    if !metadata.authors.is_empty() {
        output.string("authors");
        output.strings(metadata.authors);
    }
    output.string("capabilities");
    output.strings(metadata.capabilities);
    output.string("can_discover");
    output.boolean(metadata.can_discover);
    output.string("can_explore");
    output.boolean(metadata.can_explore);

    output.string("dependencies");
    output.map(1);
    output.string("nosqlmap");
    output.map(1);
    output.string("version");
    output.string("*");
    output.string("consumes");
    output.protocols(manifest.consumes);
    output.string("produces");
    output.protocols(manifest.produces);
    if has_exports {
        output.string("exports");
        output.map(1);
        output.string("functions");
        let functions = manifest.exports.functions;
        output.array(functions.len());
        let mut i = 0;
        while i < functions.len() {
            output.string(functions[i].0);
            i += 1;
        }
    }
    assert!(
        output.len <= 64 * 1024,
        "embedded manifest exceeds 64 KiB"
    );
    output
}

struct Encoder<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Encoder<N> {
    const fn raw(&mut self, data: &[u8]) {
        if N != 0 {
            let mut i = 0;
            while i < data.len() {
                self.bytes[self.len + i] = data[i];
                i += 1;
            }
        }
        self.len += data.len();
    }

    const fn blob_header(&mut self, tag: u8, len: usize) {
        assert!(len <= u32::MAX as usize);
        self.raw(&[tag]);
        self.raw(&(len as u32).to_be_bytes());
    }

    const fn string(&mut self, value: &str) {
        self.blob_header(0xDB, value.len());
        self.raw(value.as_bytes());
    }

    const fn strings(&mut self, values: &[&str]) {
        self.array(values.len());
        let mut i = 0;
        while i < values.len() {
            self.string(values[i]);
            i += 1;
        }
    }

    const fn map(&mut self, len: u8) {
        assert!(len < 16);
        self.raw(&[0x80 | len]);
    }

    const fn array(&mut self, len: usize) {
        self.blob_header(0xDD, len);
    }

    const fn boolean(&mut self, value: bool) {
        self.raw(&[0xC2 + value as u8]);
    }

    const fn protocols(&mut self, protocols: &[Protocol]) {
        self.array(protocols.len());
        let mut i = 0;
        while i < protocols.len() {
            let (name, version) = protocols[i];
            assert!(
                !name.is_empty(),
                "state protocol name must not be empty"
            );
            self.map(2);
            self.string("protocol");
            self.string(name);
            self.string("version");
            self.raw(&[0xCC, version]);
            i += 1;
        }
    }
}
