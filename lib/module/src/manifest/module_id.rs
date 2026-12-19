pub const fn is_module_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if matches!(
        bytes,
        b"as"
            | b"async"
            | b"await"
            | b"break"
            | b"const"
            | b"continue"
            | b"crate"
            | b"dyn"
            | b"else"
            | b"enum"
            | b"extern"
            | b"false"
            | b"fn"
            | b"for"
            | b"if"
            | b"impl"
            | b"in"
            | b"let"
            | b"loop"
            | b"match"
            | b"mod"
            | b"move"
            | b"mut"
            | b"pub"
            | b"ref"
            | b"return"
            | b"self"
            | b"static"
            | b"struct"
            | b"super"
            | b"trait"
            | b"true"
            | b"type"
            | b"unsafe"
            | b"use"
            | b"where"
            | b"while"
            | b"abstract"
            | b"become"
            | b"box"
            | b"do"
            | b"final"
            | b"gen"
            | b"macro"
            | b"override"
            | b"priv"
            | b"try"
            | b"typeof"
            | b"unsized"
            | b"virtual"
            | b"yield"
    ) {
        return false;
    }
    if bytes.is_empty() || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut previous_separator = false;
    let mut index = 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'_' {
            if previous_separator {
                return false;
            }
            previous_separator = true;
        } else {
            if !byte.is_ascii_lowercase() && !byte.is_ascii_digit() {
                return false;
            }
            previous_separator = false;
        }
        index += 1;
    }
    !previous_separator
}
