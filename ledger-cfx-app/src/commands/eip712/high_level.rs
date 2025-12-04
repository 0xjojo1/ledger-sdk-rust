use crate::{
    CfxApp,
    eip712::{Eip712StructDef, Eip712StructImpl, SignEip712Full},
};
use async_trait::async_trait;
use ledger_sdk_eth_app::{
    EthAppError, EthAppResult,
    commands::eip712::Eip712Converter,
    types::{
        BipPath, Eip712FieldValue, Eip712StructDefinitions, Eip712StructImplementation,
        Eip712TypedData, Signature,
    },
    utils::validate_bip32_path,
};
use ledger_sdk_transport::Exchange;

/// High-level EIP-712 signing trait
#[async_trait]
pub trait SignEip712TypedData<E>
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    /// Sign EIP-712 typed data using the high-level API
    async fn sign_eip712_typed_data(
        transport: &E,
        path: &BipPath,
        typed_data: &Eip712TypedData,
    ) -> EthAppResult<Signature, E::Error>;

    /// Sign EIP-712 typed data from JSON string
    async fn sign_eip712_from_json(
        transport: &E,
        path: &BipPath,
        json_str: &str,
    ) -> EthAppResult<Signature, E::Error>;
}

#[async_trait]
impl<E> SignEip712TypedData<E> for CfxApp
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_eip712_typed_data(
        transport: &E,
        path: &BipPath,
        typed_data: &Eip712TypedData,
    ) -> EthAppResult<Signature, E::Error> {
        // Validate BIP32 path
        validate_bip32_path(path)?;

        // Convert high-level types to low-level struct definitions
        let struct_definitions = Eip712Converter::convert_types_to_definitions(&typed_data.types)
            .map_err(EthAppError::InvalidEip712Data)?;

        let mut struct_definitions_map: Eip712StructDefinitions = Default::default();
        for struct_def in struct_definitions.iter() {
            struct_definitions_map.insert(struct_def.name.clone(), struct_def.fields.clone());
        }

        // Send all struct definitions in deterministic order: alphabetical by name
        let mut defs_sorted = struct_definitions.clone();
        defs_sorted.sort_by(|a, b| a.name.cmp(&b.name));
        for struct_def in &defs_sorted {
            CfxApp::send_struct_definition(transport, struct_def).await?;
        }

        // Some Ledger firmware expect a canonical EIP712Domain value order.
        // Build the domain implementation explicitly in the order:
        // name, version, chainId, verifyingContract (when present)
        let mut domain_values: Vec<Eip712FieldValue> = Vec::new();

        if let Some(name) = &typed_data.domain.name {
            domain_values.push(Eip712FieldValue::from_string(name));
        }
        if let Some(version) = &typed_data.domain.version {
            domain_values.push(Eip712FieldValue::from_string(version));
        }
        if let Some(chain_id) = typed_data.domain.chain_id {
            // Encode as minimal big-endian for uint256
            let chain_id_val = serde_json::Value::Number(chain_id.into());
            let bytes = Eip712Converter::parse_uint_to_min_be(&chain_id_val, 32)
                .map_err(EthAppError::InvalidEip712Data)?;
            domain_values.push(Eip712FieldValue::from_bytes(bytes));
        }
        if let Some(addr) = &typed_data.domain.verifying_contract {
            let addr_val = Eip712FieldValue::from_address_string(addr)
                .map_err(EthAppError::InvalidEip712Data)?;
            domain_values.push(addr_val);
        }

        let domain_impl = Eip712StructImplementation {
            name: "EIP712Domain".to_string(),
            values: domain_values,
        };

        println!("start send domain impl");
        CfxApp::send_struct_implementation(transport, &domain_impl).await?;

        let struct_implementation = Eip712Converter::convert_message_to_implementation(
            &typed_data.message,
            &typed_data.primary_type,
            &struct_definitions_map,
        )
        .map_err(EthAppError::InvalidEip712Data)?;

        println!("start send message impl");
        // Send message struct implementation
        CfxApp::send_struct_implementation(transport, &struct_implementation).await?;

        // Perform the final signing
        CfxApp::sign_eip712_full(transport, path).await
    }

    async fn sign_eip712_from_json(
        transport: &E,
        path: &BipPath,
        json_str: &str,
    ) -> EthAppResult<Signature, E::Error> {
        // Parse and validate JSON string
        let typed_data = Eip712Converter::parse_json_to_typed_data(json_str)
            .map_err(EthAppError::InvalidEip712Data)?;

        println!("typed_data: {:?}", &typed_data);

        // Use the existing typed data signing method
        Self::sign_eip712_typed_data(transport, path, &typed_data).await
    }
}
