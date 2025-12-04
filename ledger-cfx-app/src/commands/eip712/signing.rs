use crate::{CfxApp, instructions::ins};
use async_trait::async_trait;
use ledger_sdk_device_base::{App, AppExt};
use ledger_sdk_eth_app::{
    EthAppError, EthAppResult,
    commands::parse_signature_response,
    instructions::{p1_sign_eip712, p2_sign_eip712},
    types::{BipPath, Signature},
    utils::{encode_bip32_path, validate_bip32_path},
};
use ledger_sdk_transport::{APDUCommand, Exchange};

/// EIP-712 full implementation trait
#[async_trait]
pub trait SignEip712Full<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    /// Sign an EIP-712 message using full implementation
    async fn sign_eip712_full(transport: &E, path: &BipPath) -> EthAppResult<Signature, E::Error>;
}

#[async_trait]
impl<E> SignEip712Full<E> for CfxApp
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_eip712_full(transport: &E, path: &BipPath) -> EthAppResult<Signature, E::Error> {
        // Validate BIP32 path
        validate_bip32_path(path)?;

        let path_data = encode_bip32_path(path);

        let command = APDUCommand {
            cla: Self::CLA,
            ins: ins::SIGN_ETH_EIP712,
            p1: p1_sign_eip712::FIRST_CHUNK,
            p2: p2_sign_eip712::FULL_IMPLEMENTATION,
            data: path_data,
        };

        let response = transport
            .exchange(&command)
            .await
            .map_err(|e| EthAppError::Transport(e.into()))?;

        <CfxApp as AppExt<E>>::handle_response_error(&response).map_err(EthAppError::Transport)?;

        // Parse signature from response
        parse_signature_response::<E::Error>(response.data())
    }
}
