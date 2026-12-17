//! WireGuard key helpers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use x25519_dalek::{PublicKey, StaticSecret};

/// Decode a base64 WireGuard key (must be exactly 32 bytes).
pub fn decode_key(b64: &str) -> Option<[u8; 32]> {
    let v = STANDARD.decode(b64.trim()).ok()?;
    v.try_into().ok()
}

pub fn is_valid_key(b64: &str) -> bool {
    decode_key(b64).is_some()
}

/// Generate a new private key (base64).
pub fn generate_private_key() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    // clamp per Curve25519 conventions (wg genkey does the same)
    b[0] &= 248;
    b[31] = (b[31] & 127) | 64;
    STANDARD.encode(b)
}

/// Derive the public key (base64) from a base64 private key.
pub fn public_key(private_b64: &str) -> Option<String> {
    let sk = StaticSecret::from(decode_key(private_b64)?);
    Some(STANDARD.encode(PublicKey::from(&sk).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector() {
        // from `wg pubkey` on a fixed private key
        let pk = public_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").unwrap();
        assert_eq!(pk, "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=");
        let k = generate_private_key();
        assert!(public_key(&k).is_some());
    }
}
