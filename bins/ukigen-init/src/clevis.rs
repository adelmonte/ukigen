//! clevis LUKS tokens (filled in by the clevis stage).

use std::sync::atomic::AtomicBool;

use ukigen_luks::Token;
use zeroize::Zeroizing;

use crate::tokens::TokenError;

pub fn token_password(_t: &Token, _version: u16, _cancel: &AtomicBool) -> Result<Zeroizing<Vec<u8>>, TokenError> {
    Err(TokenError::Skip("clevis tokens are not supported yet".into()))
}
