//! systemd-fido2 LUKS tokens (filled in by the FIDO2 stage).

use std::sync::atomic::AtomicBool;

use ukigen_luks::Token;
use zeroize::Zeroizing;

use crate::tokens::TokenError;

pub fn token_password(_t: &Token, _name: &str, _cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    Err(TokenError::Skip("FIDO2 tokens are not supported yet".into()))
}
