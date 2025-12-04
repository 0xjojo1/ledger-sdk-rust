use crate::CfxApp;
use crate::instructions::{ins, p2_sign_message};
use async_trait::async_trait;
use ledger_sdk_device_base::{App, AppExt};
use ledger_sdk_eth_app::{
    EthAppError, EthAppResult,
    commands::parse_signature_response,
    instructions::length,
    types::{SignMessageParams, Signature},
    utils::{chunk_data, encode_bip32_path, validate_bip32_path},
};
use ledger_sdk_transport::{APDUCommand, Exchange};

#[async_trait]
pub trait SignPersonalMessage<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    /// Sign an Ethereum personal message using the given BIP 32 path
    async fn sign_personal_message(
        transport: &E,
        params: SignMessageParams,
    ) -> EthAppResult<Signature, E::Error>;
}

#[async_trait]
impl<E> SignPersonalMessage<E> for CfxApp
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_personal_message(
        transport: &E,
        params: SignMessageParams,
    ) -> EthAppResult<Signature, E::Error> {
        // Validate BIP32 path
        validate_bip32_path(&params.path)?;

        // Check message size
        if params.message.is_empty() {
            return Err(EthAppError::InvalidMessage(
                "Message cannot be empty".to_string(),
            ));
        }

        let path_data = encode_bip32_path(&params.path);

        let first_command = APDUCommand {
            cla: Self::CLA,
            ins: ins::SIGN_ETH_PERSONAL_MESSAGE,
            p1: 0x00,
            p2: p2_sign_message::P2_SIGN_TX_MORE,
            data: path_data,
        };

        let mut response = transport
            .exchange(&first_command)
            .await
            .map_err(|e| EthAppError::Transport(e.into()))?;

        <CfxApp as AppExt<E>>::handle_response_error(&response).map_err(EthAppError::Transport)?;

        let remaining_chunks = chunk_data(&params.message, length::MAX_MESSAGE_CHUNK_SIZE);

        // Send remaining chunks
        let mut index = 1;
        let chunk_len = remaining_chunks.len();
        for chunk in remaining_chunks {
            let command = APDUCommand {
                cla: Self::CLA,
                ins: ins::SIGN_ETH_PERSONAL_MESSAGE,
                p1: index as u8,
                p2: if index == chunk_len {
                    p2_sign_message::P2_SIGN_TX_LAST
                } else {
                    p2_sign_message::P2_SIGN_TX_MORE
                },
                data: chunk,
            };

            response = transport
                .exchange(&command)
                .await
                .map_err(|e| EthAppError::Transport(e.into()))?;

            <CfxApp as AppExt<E>>::handle_response_error_signature(&response)
                .map_err(EthAppError::Transport)?;

            index += 1;
        }

        // Parse signature from final response
        parse_signature_response::<E::Error>(response.data())
    }
}
