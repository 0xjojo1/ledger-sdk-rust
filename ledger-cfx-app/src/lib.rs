use async_trait::async_trait;
use ledger_sdk_device_base::App;
use ledger_sdk_eth_app::{
    EthAppResult,
    types::{
        BipPath, Eip712StructDefinition, Eip712StructImplementation, Eip712TypedData,
        SignMessageParams, Signature,
    },
};
use ledger_sdk_transport::Exchange;

mod commands;
mod instructions;

pub use commands::*;

/// Ethereum app marker implementing `App` trait CLA.
#[derive(Debug, Clone)]
pub struct CfxApp;

impl App for CfxApp {
    /// CLA for Conflux app on Ledger (0xE0)
    const CLA: u8 = 0xE0;
}

#[derive(Debug)]
pub struct ConfluxApp<E: Exchange> {
    transport: E,
}

impl<E: Exchange> ConfluxApp<E> {
    /// Create a new Ethereum application client
    pub fn new(transport: E) -> Self {
        Self { transport }
    }

    /// Get a reference to the underlying transport
    pub fn transport(&self) -> &E {
        &self.transport
    }
}

#[async_trait]
impl<E> SignPersonalMessage<E> for ConfluxApp<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_personal_message(
        transport: &E,
        params: SignMessageParams,
    ) -> EthAppResult<Signature, E::Error> {
        CfxApp::sign_personal_message(transport, params).await
    }
}

#[async_trait]
impl<E> SignEip712Full<E> for ConfluxApp<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_eip712_full(transport: &E, path: &BipPath) -> EthAppResult<Signature, E::Error> {
        CfxApp::sign_eip712_full(transport, path).await
    }
}

#[async_trait]
impl<E> Eip712StructDef<E> for ConfluxApp<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn send_struct_definition(
        transport: &E,
        struct_def: &Eip712StructDefinition,
    ) -> EthAppResult<(), E::Error> {
        CfxApp::send_struct_definition(transport, struct_def).await
    }
}

#[async_trait]
impl<E> Eip712StructImpl<E> for ConfluxApp<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn send_struct_implementation(
        transport: &E,
        struct_impl: &Eip712StructImplementation,
    ) -> EthAppResult<(), E::Error> {
        CfxApp::send_struct_implementation(transport, struct_impl).await
    }

    async fn set_array_size(transport: &E, size: u8) -> EthAppResult<(), E::Error> {
        CfxApp::set_array_size(transport, size).await
    }
}

impl<E> ConfluxApp<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    /// Sign an Ethereum personal message
    ///
    /// Signs a message using the personal_sign specification. The message will be
    /// displayed on the device for user confirmation.
    ///
    /// # Arguments
    ///
    /// * `params` - Parameters including BIP32 path and message data
    ///
    ///
    pub async fn sign_personal_message(
        &self,
        params: SignMessageParams,
    ) -> EthAppResult<Signature, E::Error> {
        CfxApp::sign_personal_message(&self.transport, params).await
    }

    /// Sign an EIP-712 message using full implementation
    ///
    /// This mode requires sending struct definitions and implementations before
    /// calling this final signing method. Use the struct definition and
    /// implementation methods first to set up the EIP-712 data.
    ///
    /// **Version Requirements**: Requires app version >= 1.9.19
    ///
    /// # Arguments
    ///
    /// * `path` - BIP32 derivation path for the signing key
    ///
    /// # Errors
    ///
    /// Returns `EthAppError::UnsupportedVersion` if app version is below 1.9.19
    ///
    pub async fn sign_eip712_full(&self, path: &BipPath) -> EthAppResult<Signature, E::Error> {
        // Check version requirement for EIP-712 full (>= 1.9.19)
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 full implementation requires app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::sign_eip712_full(&self.transport, path).await
    }

    /// Send EIP-712 struct definition to the device
    ///
    /// This method sends type definitions for EIP-712 structures. Must be called
    /// before sending struct implementations in full EIP-712 mode.
    ///
    /// **Version Requirements**: Requires app version >= 1.9.19
    ///
    /// # Arguments
    ///
    /// * `struct_def` - The struct definition including name and field types
    ///
    /// # Errors
    ///
    /// Returns `EthAppError::UnsupportedVersion` if app version is below 1.9.19
    ///
    pub async fn send_struct_definition(
        &self,
        struct_def: &Eip712StructDefinition,
    ) -> EthAppResult<(), E::Error> {
        // Check version requirement for EIP-712 full implementation
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 struct definitions require app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::send_struct_definition(&self.transport, struct_def).await
    }

    /// Send EIP-712 struct implementation to the device
    ///
    /// This method sends the actual data values for EIP-712 structures.
    /// Must be called after sending struct definitions.
    ///
    /// **Version Requirements**: Requires app version >= 1.9.19
    ///
    /// # Arguments
    ///
    /// * `struct_impl` - The struct implementation with field values
    /// * `complete` - Whether this is a complete send or partial
    ///
    /// # Errors
    ///
    /// Returns `EthAppError::UnsupportedVersion` if app version is below 1.9.19
    ///
    pub async fn send_struct_implementation(
        &self,
        struct_impl: &Eip712StructImplementation,
    ) -> EthAppResult<(), E::Error> {
        // Check version requirement for EIP-712 full implementation
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 struct implementations require app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::send_struct_implementation(&self.transport, struct_impl).await
    }

    /// Set array size for upcoming array fields in EIP-712 implementation
    ///
    /// **Version Requirements**: Requires app version >= 1.9.19
    ///
    /// # Arguments
    ///
    /// * `size` - The size of the array
    ///
    /// # Errors
    ///
    /// Returns `EthAppError::UnsupportedVersion` if app version is below 1.9.19
    ///
    pub async fn set_array_size(&self, size: u8) -> EthAppResult<(), E::Error> {
        // Check version requirement for EIP-712 full implementation
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 array operations require app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::set_array_size(&self.transport, size).await
    }

    pub async fn sign_eip712_typed_data(
        &self,
        path: &BipPath,
        typed_data: &Eip712TypedData,
    ) -> EthAppResult<Signature, E::Error> {
        // Check version requirement for EIP-712 full implementation
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 typed data signing requires app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::sign_eip712_typed_data(&self.transport, path, typed_data).await
    }

    pub async fn sign_eip712_from_json(
        &self,
        path: &BipPath,
        json_str: &str,
    ) -> EthAppResult<Signature, E::Error> {
        // Check version requirement for EIP-712 full implementation
        // let config = self.get_configuration().await?;
        // if !config.version.supports_eip712_full() {
        //     return Err(EthAppError::UnsupportedVersion(format!(
        //         "EIP-712 JSON signing requires app version >= 1.9.19, found {}",
        //         config.version
        //     )));
        // }

        CfxApp::sign_eip712_from_json(&self.transport, path, json_str).await
    }
}
