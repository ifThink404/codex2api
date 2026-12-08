use bytes::BytesMut;
use h2::hpack::{Encoder, Header, BytesStr};
use http::{header::{HeaderName, HeaderValue}, Method, StatusCode};
use serde_json::{Value, json};
use std::io::{self, Read};

fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let cases: Value = serde_json::from_str(&input).unwrap();
    let mut output = Vec::new();
    for case in cases.as_array().unwrap() {
        let mut encoder = Encoder::default();
        let mut blocks = Vec::new();
        for block in case["blocks"].as_array().unwrap() {
            if let Some(sizes) = block["sizes"].as_array() {
                for size in sizes { encoder.update_max_size(size.as_u64().unwrap() as usize); }
            }
            let mut fields = Vec::new();
            let mut last_name = String::new();
            for f in block["fields"].as_array().unwrap() {
                let name = f["name"].as_str().unwrap();
                let text = f["value"].as_str().unwrap();
                let bs = || BytesStr::try_from(bytes::Bytes::copy_from_slice(text.as_bytes())).unwrap();
                let field = match name {
                    ":method" => Header::Method(Method::from_bytes(text.as_bytes()).unwrap()),
                    ":scheme" => Header::Scheme(bs()),
                    ":authority" => Header::Authority(bs()),
                    ":path" => Header::Path(bs()),
                    ":status" => Header::Status(StatusCode::from_bytes(text.as_bytes()).unwrap()),
                    _ => {
                        let mut value = HeaderValue::from_bytes(text.as_bytes()).unwrap();
                        value.set_sensitive(f["sensitive"].as_bool().unwrap_or(false));
                        Header::Field { name: if last_name == name { None } else { Some(HeaderName::from_bytes(name.as_bytes()).unwrap()) }, value }
                    }
                };
                fields.push(field);
                last_name = name.to_string();
            }
            let mut buf = BytesMut::new();
            encoder.encode(fields, &mut buf);
            let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            let mut result = block.clone();
            result["hex"] = json!(hex);
            blocks.push(result);
        }
        output.push(json!({"name":case["name"],"blocks":blocks}));
    }
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
}
