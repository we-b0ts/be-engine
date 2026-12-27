//! Header names and ownership checks shared by policy admission and wire handling.
pub const GLOBAL_HTTP_ID: &str = "global.http";
pub const X_REQUEST_ID: &str = "x-request-id";

pub const STANDARD_RESPONSE_HEADERS: [&str; 15] = [
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "allow",
    "cache-control",
    "content-disposition",
    "content-type",
    "location",
    "sec-websocket-protocol",
    "vary",
    "www-authenticate",
    X_REQUEST_ID,
];

pub fn is_framing_or_integrity(header: &http::header::HeaderName) -> bool {
    matches!(
        header.as_str(),
        "content-length" | "transfer-encoding" | "connection" | "trailer" | "content-encoding"
    ) || is_integrity_header(header.as_str())
}

pub fn is_integrity_header(name: &str) -> bool {
    matches!(
        name,
        "content-md5"
            | "digest"
            | "content-digest"
            | "repr-digest"
            | "signature"
            | "signature-input"
    )
}
