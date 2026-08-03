//! Solana JSON-RPC, split so the parsing is testable without a network.
//!
//! Everything that interprets a response lives in this module's pure half and
//! is covered by `cargo test` on the host. Only the transport is
//! wasm-gated — `waki` over `wasi:http`, since a component has no socket
//! surface and `reqwest` cannot work here.

use warden_core::Denial;

/// Build the `getAccountInfo` request body for a nonce account.
///
/// base64 rather than the default base58: nonce accounts are 80 bytes, and
/// the RPC refuses base58 encoding above 129 bytes, so base58 works today and
/// would break on any larger account. Choosing the encoding that does not
/// have a cliff avoids a latent failure.
pub fn get_account_info_body(pubkey: &str) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pubkey, { "encoding": "base64", "commitment": "confirmed" }]
    })
    .to_string()
}

/// Extract raw account bytes from a `getAccountInfo` response.
///
/// Handles the three shapes that matter: a JSON-RPC error, a null value
/// (account does not exist), and the `[data, encoding]` tuple.
pub fn parse_account_data(body: &str) -> Result<Vec<u8>, Denial> {
    use base64::Engine as _;

    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|_| Denial::RpcFailed("response was not JSON"))?;

    if v.get("error").is_some() {
        return Err(Denial::RpcFailed("node returned an error"));
    }

    let value = v
        .get("result")
        .and_then(|r| r.get("value"))
        .ok_or(Denial::RpcFailed("response had no result.value"))?;

    if value.is_null() {
        return Err(Denial::RpcFailed("account does not exist"));
    }

    let encoded = value
        .get("data")
        .and_then(|d| d.get(0))
        .and_then(|d| d.as_str())
        .ok_or(Denial::RpcFailed("result.value.data was not [data, encoding]"))?;

    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| Denial::RpcFailed("account data was not valid base64"))
}

/// Fetch account data over `wasi:http`.
#[cfg(target_family = "wasm")]
pub fn fetch_account(rpc_url: &str, pubkey: &str) -> Result<Vec<u8>, Denial> {
    let resp = waki::Client::new()
        .post(rpc_url)
        .header("Content-Type", "application/json")
        .body(get_account_info_body(pubkey).into_bytes())
        .connect_timeout(std::time::Duration::from_secs(10))
        .send()
        .map_err(|_| Denial::RpcFailed("request failed"))?;

    let bytes = resp.body().map_err(|_| Denial::RpcFailed("could not read response body"))?;
    let text = String::from_utf8(bytes).map_err(|_| Denial::RpcFailed("response was not UTF-8"))?;
    parse_account_data(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_body_asks_for_base64() {
        let b = get_account_info_body("NonceAcc111");
        assert!(b.contains("getAccountInfo"));
        assert!(b.contains("base64"), "base58 has a 129-byte cliff; do not use it");
    }

    #[test]
    fn parses_the_data_tuple() {
        let body = r#"{"jsonrpc":"2.0","result":{"value":{"data":["AQIDBA==","base64"],
                       "lamports":1447680}},"id":1}"#;
        assert_eq!(parse_account_data(body).unwrap(), vec![1, 2, 3, 4]);
    }

    /// A missing account must be an error, not an empty buffer that then
    /// parses as a zeroed nonce.
    #[test]
    fn null_value_means_the_account_does_not_exist() {
        let body = r#"{"jsonrpc":"2.0","result":{"value":null},"id":1}"#;
        assert!(parse_account_data(body).is_err());
    }

    #[test]
    fn jsonrpc_error_is_surfaced() {
        let body = r#"{"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid"},"id":1}"#;
        assert!(parse_account_data(body).is_err());
    }

    #[test]
    fn garbage_never_panics() {
        for b in ["", "not json", "{}", r#"{"result":{}}"#, r#"{"result":{"value":{"data":[]}}}"#] {
            assert!(parse_account_data(b).is_err(), "should error on {b:?}");
        }
    }
}
