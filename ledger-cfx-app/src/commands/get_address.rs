use async_trait::async_trait;
use ledger_sdk_eth_app::{types::{GetAddressParams, PublicKeyInfo}, EthAppResult};
use ledger_sdk_transport::{APDUCommand, Exchange};

#[async_trait]
pub trait GetAddress<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    /// Get Ethereum public address for the given BIP 32 path
    async fn get_address(
        transport: &E,
        params: GetAddressParams,
    ) -> EthAppResult<PublicKeyInfo, E::Error>;
}