// SPDX-License-Identifier: Apache-2.0

//! Command implementations for Ethereum application

pub mod eip712;
pub mod get_address;
pub mod get_config;
pub mod sign_message;
pub mod sign_transaction;

pub use eip712::*;
pub use get_address::*;
pub use get_config::*;
pub use sign_message::*;
pub use sign_transaction::*;

use crate::{types::Signature, EthAppError, EthAppResult};

/// Parse signature response data
pub fn parse_signature_response<E: std::error::Error>(data: &[u8]) -> EthAppResult<Signature, E> {
    if data.len() != 65 {
        return Err(EthAppError::InvalidResponseData(format!(
            "Invalid signature response length: {} bytes (expected 65)",
            data.len()
        )));
    }

    let v = data[0];
    let r = data[1..33].to_vec();
    let s = data[33..65].to_vec();

    Signature::new(v, r, s).map_err(|e| EthAppError::InvalidSignature(e))
}
