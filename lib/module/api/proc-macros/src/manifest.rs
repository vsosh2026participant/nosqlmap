use proc_macro2::{Span, TokenStream};
use quote::quote;
use serde_json::{Map, Value};
use syn::{Expr, ExprPath, ExprStruct, Lit, LitByteStr, Member, parse_quote};

type Table = Map<String, Value>;

pub fn expand(mut input: ExprStruct) -> syn::Result<TokenStream> {
    normalize_fields(&mut input)?;
    let slots = extract_constants(&mut input);
    let mut manifest = fields(&input)?;
    let dependencies = manifest
        .entry("dependencies")
        .or_insert_with(|| Value::Object(Table::new()));
    let Value::Object(dependencies) = dependencies else {
        return Err(syn::Error::new_spanned(
            &input,
            "expected module dependencies",
        ));
    };
    dependencies
        .entry("nosqlmap")
        .or_insert_with(|| serde_json::json!({"version": "*"}));
    let mut schema_input = manifest.clone();
    let Some(Value::Object(metadata)) = schema_input.get_mut("metadata") else {
        return Err(syn::Error::new_spanned(
            input,
            "expected a metadata struct",
        ));
    };
    for key in ["id", "version", "api_version", "schema_version"] {
        if metadata.contains_key(key) {
            return Err(syn::Error::new_spanned(
                &input,
                format!("metadata.{key} is supplied by the SDK"),
            ));
        }
    }
    metadata.insert("id".into(), Value::from("placeholder"));
    metadata.insert("version".into(), Value::from("0.0.0"));
    metadata.insert("api_version".into(), Value::from("0.0.0"));
    metadata.insert(
        "schema_version".into(),
        Value::from(nosqlmap_module::ModuleManifest::SCHEMA_VERSION),
    );
    serde_json::from_value::<nosqlmap_module::ModuleManifest>(Value::Object(
        schema_input,
    ))
    .map_err(|error| {
        syn::Error::new_spanned(
            &input,
            format!("invalid module manifest: {error}"),
        )
    })?;

    let mut encoder = Encoder::default();
    encoder.encode(&Value::Object(manifest), &slots, &mut Vec::new())?;
    encoder.flush();
    let parts = encoder.parts;
    Ok(quote!(&[#(#parts),*]))
}

fn normalize_fields(input: &mut ExprStruct) -> syn::Result<()> {
    if let Some(rest) = input.rest.take() {
        let Expr::Call(call) = *rest else {
            return Err(syn::Error::new_spanned(
                rest,
                "expected a manifest constructor after `..`",
            ));
        };
        let base = constructor(&call)?.ok_or_else(|| {
            syn::Error::new_spanned(
                &call,
                "expected a manifest constructor after `..`",
            )
        })?;
        if input.path.segments.last().map(|part| &part.ident)
            != base.path.segments.last().map(|part| &part.ident)
        {
            return Err(syn::Error::new_spanned(
                call,
                "constructor must match the declaration type",
            ));
        }
        for field in base.fields {
            if !input
                .fields
                .iter()
                .any(|entry| entry.member == field.member)
            {
                input.fields.push(field);
            }
        }
    }
    for field in &mut input.fields {
        normalize_value(&mut field.expr)?;
    }
    Ok(())
}

fn normalize_value(expr: &mut Expr) -> syn::Result<()> {
    if let Expr::Call(call) = expr
        && let Some(declaration) = constructor(call)?
    {
        *expr = Expr::Struct(declaration);
    }
    match expr {
        Expr::Struct(declaration) => normalize_fields(declaration),
        Expr::Reference(reference) => normalize_value(&mut reference.expr),
        Expr::Array(array) => {
            for item in &mut array.elems {
                normalize_value(item)?;
            }
            Ok(())
        },
        _ => Ok(()),
    }
}

fn constructor(call: &syn::ExprCall) -> syn::Result<Option<ExprStruct>> {
    let Expr::Path(path) = &*call.func else {
        return Ok(None);
    };
    let mut segments = path.path.segments.iter().rev();
    let (Some(method), Some(ty)) = (segments.next(), segments.next()) else {
        return Ok(None);
    };
    if method.ident != "new" {
        return Ok(None);
    }
    let names: &[&str] = match ty.ident.to_string().as_str() {
        "Manifest" => &["metadata"],
        "Metadata" => &["name"],
        "Dependency" => &["id", "version"],
        "Conflict" => &["id"],
        _ => return Ok(None),
    };
    if call.args.len() != names.len() {
        return Err(syn::Error::new_spanned(
            call,
            format!("expected {} constructor argument(s)", names.len()),
        ));
    }
    let ty = &ty.ident;
    let names = names.iter().map(|name| syn::Ident::new(name, ty.span()));
    let arguments = call.args.iter();
    Ok(Some(parse_quote!(#ty { #(#names: #arguments),* })))
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Field(String),
    Index(usize),
}

enum Slot {
    Protocol(ExprPath),
    Operation(ExprPath),
}

type Slots = std::collections::BTreeMap<Vec<Key>, Slot>;

fn extract_constants(input: &mut ExprStruct) -> Slots {
    let mut slots = Slots::new();
    for field in &mut input.fields {
        let Member::Named(name) = &field.member else {
            continue;
        };
        let name = name.to_string();
        match (name.as_str(), &mut field.expr) {
            ("consumes" | "produces", value) => {
                collect_slots(value, &[Key::Field(name)], true, &mut slots)
            },
            ("exports", Expr::Struct(exports)) => {
                collect_function_slots(exports, &[Key::Field(name)], &mut slots)
            },
            ("dependencies", value) => {
                let Expr::Array(dependencies) = peel_reference_mut(value)
                else {
                    continue;
                };
                for dependency in &mut dependencies.elems {
                    let Expr::Struct(dependency) = dependency else {
                        continue;
                    };
                    let Some(id) = dependency.fields.iter().find_map(|field| {
                        match (&field.member, &field.expr) {
                            (Member::Named(name), Expr::Lit(literal))
                                if name == "id" =>
                            {
                                if let Lit::Str(id) = &literal.lit {
                                    Some(id.value())
                                } else {
                                    None
                                }
                            },
                            _ => None,
                        }
                    }) else {
                        continue;
                    };
                    collect_function_slots(
                        dependency,
                        &[Key::Field(name.clone()), Key::Field(id)],
                        &mut slots,
                    );
                }
            },
            _ => {},
        }
    }
    slots
}

fn peel_reference_mut(expr: &mut Expr) -> &mut Expr {
    if let Expr::Reference(reference) = expr {
        &mut reference.expr
    } else {
        expr
    }
}

fn collect_function_slots(
    declaration: &mut ExprStruct,
    prefix: &[Key],
    slots: &mut Slots,
) {
    for field in &mut declaration.fields {
        if matches!(&field.member, Member::Named(name) if name == "functions") {
            let mut path = prefix.to_vec();
            path.push(Key::Field("functions".into()));
            collect_slots(&mut field.expr, &path, false, slots);
        }
    }
}

fn collect_slots(
    expr: &mut Expr,
    prefix: &[Key],
    protocol: bool,
    slots: &mut Slots,
) {
    let Expr::Array(array) = peel_reference_mut(expr) else {
        return;
    };
    for (index, value) in array.elems.iter_mut().enumerate() {
        let Expr::Path(path) = value else { continue };
        let mut key = prefix.to_vec();
        key.push(Key::Index(index));
        let slot = if protocol {
            Slot::Protocol(path.clone())
        } else {
            Slot::Operation(path.clone())
        };
        *value = if protocol {
            parse_quote!(placeholder {
                version: 1
            })
        } else {
            parse_quote!("placeholder")
        };
        slots.insert(key, slot);
    }
}

#[derive(Default)]
struct Encoder {
    bytes: Vec<u8>,
    parts: Vec<TokenStream>,
}

impl Encoder {
    fn flush(&mut self) {
        if !self.bytes.is_empty() {
            let bytes = LitByteStr::new(&self.bytes, Span::call_site());
            self.parts.push(quote!((#bytes, None, None)));
            self.bytes.clear();
        }
    }

    fn encode(
        &mut self,
        value: &Value,
        slots: &Slots,
        path: &mut Vec<Key>,
    ) -> syn::Result<()> {
        if let Some(slot) = slots.get(path) {
            match slot {
                Slot::Protocol(constant) => {
                    self.bytes.extend_from_slice(b"\x82\xa8protocol");
                    self.flush();
                    self.parts.push(quote!((b"", Some((#constant).0), None)));
                    self.bytes.extend_from_slice(b"\xa7version");
                    self.flush();
                    self.parts.push(quote!((b"", None, Some((#constant).1))));
                },
                Slot::Operation(constant) => {
                    self.flush();
                    self.parts.push(quote!((b"", Some((#constant).0), None)));
                },
            }
            return Ok(());
        }
        if !slots.keys().any(|key| key.starts_with(path)) {
            return self.literal(value);
        }
        let error =
            |message: String| syn::Error::new(Span::call_site(), message);
        match value {
            Value::Object(table) => {
                rmp::encode::write_map_len(&mut self.bytes, table.len() as u32)
                    .map_err(|e| error(e.to_string()))?;
                for (key, value) in table {
                    self.literal(&Value::String(key.clone()))?;
                    path.push(Key::Field(key.clone()));
                    self.encode(value, slots, path)?;
                    path.pop();
                }
            },
            Value::Array(values) => {
                rmp::encode::write_array_len(
                    &mut self.bytes,
                    values.len() as u32,
                )
                .map_err(|e| error(e.to_string()))?;
                for (index, value) in values.iter().enumerate() {
                    path.push(Key::Index(index));
                    self.encode(value, slots, path)?;
                    path.pop();
                }
            },
            _ => self.literal(value)?,
        }
        Ok(())
    }

    fn literal(&mut self, value: &Value) -> syn::Result<()> {
        self.bytes.extend(
            rmp_serde::to_vec(value)
                .map_err(|error| syn::Error::new(Span::call_site(), error))?,
        );
        Ok(())
    }
}

fn fields(input: &ExprStruct) -> syn::Result<Table> {
    let mut table = Table::new();
    for field in &input.fields {
        let Member::Named(name) = &field.member else {
            return Err(syn::Error::new_spanned(
                field,
                "manifest fields must be named",
            ));
        };
        if matches!(&field.expr, Expr::Path(path) if path.path.segments.last().is_some_and(|part| part.ident == "None"))
        {
            continue;
        }
        let key = name.to_string();
        let entry = match key.as_str() {
            "consumes" | "produces" => protocols(&field.expr)?,
            "dependencies" | "conflicts" => named_table(&field.expr, &key)?,
            _ => value(&field.expr)?,
        };
        if table.insert(key, entry).is_some() {
            return Err(syn::Error::new_spanned(
                name,
                "duplicate manifest field",
            ));
        }
    }
    Ok(table)
}

fn named_entries(expr: &Expr) -> syn::Result<Vec<(String, Table)>> {
    let expr = if let Expr::Reference(reference) = expr {
        &reference.expr
    } else {
        expr
    };
    let Expr::Array(array) = expr else {
        return Err(syn::Error::new_spanned(
            expr,
            "expected an array of named entries",
        ));
    };
    array
        .elems
        .iter()
        .map(|entry| {
            let Expr::Struct(entry) = entry else {
                return Err(syn::Error::new_spanned(
                    entry,
                    "expected a named entry",
                ));
            };
            let name = entry.path.get_ident().ok_or_else(|| {
                syn::Error::new_spanned(
                    &entry.path,
                    "expected an unqualified name",
                )
            })?;
            Ok((name.to_string(), fields(entry)?))
        })
        .collect()
}

fn protocols(expr: &Expr) -> syn::Result<Value> {
    named_entries(expr)?
        .into_iter()
        .map(|(name, mut fields)| {
            if fields
                .insert("protocol".into(), Value::String(name))
                .is_some()
            {
                return Err(syn::Error::new_spanned(
                    expr,
                    "protocol name comes from the entry identifier",
                ));
            }
            Ok(Value::Object(fields))
        })
        .collect::<syn::Result<Vec<_>>>()
        .map(Value::Array)
}

fn named_table(expr: &Expr, field: &str) -> syn::Result<Value> {
    let declaration = if let Expr::Reference(reference) = expr {
        &reference.expr
    } else {
        expr
    };
    let Expr::Array(entries) = declaration else {
        return Err(syn::Error::new_spanned(
            expr,
            "expected an array of module declarations",
        ));
    };
    let mut table = Table::new();
    for entry in &entries.elems {
        let Expr::Struct(entry) = entry else {
            return Err(syn::Error::new_spanned(
                entry,
                "expected Dependency or Conflict",
            ));
        };
        let mut values = fields(entry)?;
        let Some(Value::String(id)) = values.remove("id") else {
            return Err(syn::Error::new_spanned(entry, "expected a module id"));
        };
        if !nosqlmap_module::manifest::is_module_id(&id) {
            return Err(syn::Error::new_spanned(
                entry,
                format!("invalid module ID {id:?} in {field}"),
            ));
        }
        if field == "dependencies" {
            values.entry("version").or_insert_with(|| Value::from("*"));
        }
        if table.insert(id, Value::Object(values)).is_some() {
            return Err(syn::Error::new_spanned(
                entry,
                format!("duplicate entry in {field}"),
            ));
        }
    }
    Ok(Value::Object(table))
}

fn value(expr: &Expr) -> syn::Result<Value> {
    match expr {
        Expr::Reference(reference) => value(&reference.expr),
        Expr::Call(call) if matches!(&*call.func, Expr::Path(path) if path.path.segments.last().is_some_and(|part| part.ident == "Some")) => {
            match call.args.first().filter(|_| call.args.len() == 1) {
                Some(inner) => value(inner),
                None => Err(syn::Error::new_spanned(
                    expr,
                    "expected one argument to Some",
                )),
            }
        },
        Expr::Struct(value) => fields(value).map(Value::Object),
        Expr::Array(array) => array
            .elems
            .iter()
            .map(value)
            .collect::<syn::Result<Vec<_>>>()
            .map(Value::Array),
        Expr::Lit(literal) => match &literal.lit {
            Lit::Str(value) => Ok(Value::String(value.value())),
            Lit::Bool(value) => Ok(Value::Bool(value.value)),
            Lit::Int(value) => value.base10_parse::<i64>().map(Value::from),
            _ => Err(syn::Error::new_spanned(
                expr,
                "expected a string, bool, or integer",
            )),
        },
        _ => Err(syn::Error::new_spanned(
            expr,
            "expected manifest literals, arrays, or named fields",
        )),
    }
}
