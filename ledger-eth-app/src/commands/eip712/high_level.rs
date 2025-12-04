// SPDX-License-Identifier: Apache-2.0

//! High-level EIP-712 API matching viem interface
//!
//! This module provides a high-level API for EIP-712 signing that matches the viem interface,
//! making it easy to work with standard typed data structures.

use super::schema::*;
use crate::commands::{Eip712StructDef, Eip712StructImpl, SignEip712Full};
use crate::errors::{EthAppError, EthAppResult};
use crate::types::{
    Eip712ArrayLevel, Eip712Domain, Eip712Field, Eip712FieldDefinition, Eip712FieldType,
    Eip712FieldValue, Eip712Struct, Eip712StructDefinition, Eip712StructDefinitions,
    Eip712StructImplementation, Eip712TypedData, Eip712Types,
};
use crate::utils::validate_bip32_path;
use crate::{BipPath, Eip712Filtering, EthApp};
use async_trait::async_trait;
use ledger_sdk_transport::Exchange;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Zero};
use serde_json::{from_str, Value};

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
    ) -> EthAppResult<crate::types::Signature, E::Error>;

    /// Sign EIP-712 typed data from JSON string
    async fn sign_eip712_from_json(
        transport: &E,
        path: &BipPath,
        json_str: &str,
    ) -> EthAppResult<crate::types::Signature, E::Error>;
}

/// Convert high-level EIP-712 types to low-level struct definitions
pub struct Eip712Converter;

impl Eip712Converter {
    /// Convert a high-level field type string to low-level Eip712FieldType
    pub fn parse_field_type(type_str: &str) -> Result<Eip712FieldType, String> {
        let type_str = type_str.trim();

        // Handle array types (e.g., "Person[]", "uint256[2]")
        if type_str.ends_with(']') {
            let (base_type, _array_spec) = type_str
                .split_once('[')
                .ok_or_else(|| format!("Invalid array type format: {}", type_str))?;

            let base_field_type = Self::parse_base_field_type(base_type)?;
            return Ok(base_field_type);
        }

        Self::parse_base_field_type(type_str)
    }

    pub fn parse_array_levels(type_str: &str) -> Result<Vec<Eip712ArrayLevel>, String> {
        let mut type_str = type_str.trim();
        let mut array_levels = Vec::new();

        // Handle array types (e.g., "Person[]", "uint256[2]")
        while type_str.ends_with(']') {
            let (base_type, array_spec) = type_str
                .rsplit_once('[')
                .ok_or_else(|| format!("Invalid array type format: {}", type_str))?;

            let array_spec = array_spec.trim_end_matches(']');
            let array_level = if array_spec.is_empty() {
                Eip712ArrayLevel::Dynamic
            } else {
                let size: u8 = array_spec
                    .parse()
                    .map_err(|_| format!("Invalid array size: {}", array_spec))?;
                Eip712ArrayLevel::Fixed(size)
            };

            array_levels.push(array_level);

            type_str = base_type;
        }

        array_levels.reverse();

        Ok(array_levels)
    }

    /// Parse base field type (non-array)
    fn parse_base_field_type(type_str: &str) -> Result<Eip712FieldType, String> {
        match type_str {
            "bool" => Ok(Eip712FieldType::Bool),
            "address" => Ok(Eip712FieldType::Address),
            "string" => Ok(Eip712FieldType::String),
            "bytes" => Ok(Eip712FieldType::DynamicBytes),
            _ => {
                // Handle fixed-size bytes (e.g., "bytes32")
                if let Some(size_str) = type_str.strip_prefix("bytes") {
                    if let Ok(size) = size_str.parse::<u8>() {
                        if size > 0 && size <= 32 {
                            return Ok(Eip712FieldType::FixedBytes(size));
                        }
                    }
                    return Err(format!("Invalid bytes size: {}", size_str));
                }

                // Handle integer types (e.g., "uint256", "int128")
                if let Some(size_str) = type_str.strip_prefix("uint") {
                    if let Ok(size) = size_str.parse::<u16>() {
                        if size > 0 && size <= 256 && size % 8 == 0 {
                            return Ok(Eip712FieldType::Uint((size / 8) as u8));
                        }
                    }
                    return Err(format!("Invalid uint size: {}", size_str));
                }

                if let Some(size_str) = type_str.strip_prefix("int") {
                    if let Ok(size) = size_str.parse::<u16>() {
                        if size > 0 && size <= 256 && size % 8 == 0 {
                            return Ok(Eip712FieldType::Int((size / 8) as u8));
                        }
                    }
                    return Err(format!("Invalid int size: {}", size_str));
                }

                // Custom struct type
                Ok(Eip712FieldType::Custom(type_str.to_string()))
            }
        }
    }

    /// Convert high-level EIP-712 types to low-level struct definitions
    pub fn convert_types_to_definitions(
        types: &Eip712Types,
    ) -> Result<Vec<Eip712StructDefinition>, String> {
        let mut definitions = Vec::new();

        for (struct_name, struct_def) in types {
            let mut fields = Vec::new();

            for field in &struct_def.fields {
                let field_type = Self::parse_field_type(&field.r#type)?;
                let mut field_def = Eip712FieldDefinition::new(field_type, field.name.clone());

                let array_levels = Self::parse_array_levels(&field.r#type)?;
                for level in array_levels {
                    field_def = field_def.with_array_level(level);
                }

                fields.push(field_def);
            }

            let definition = Eip712StructDefinition {
                name: struct_name.clone(),
                fields,
            };

            definitions.push(definition);
        }

        Ok(definitions)
    }

    /// Convert message value to field value
    pub fn convert_value_to_field_value(
        value: &Value,
        field_type: &Eip712FieldType,
    ) -> Result<Eip712FieldValue, String> {
        match field_type {
            Eip712FieldType::Bool => {
                let bool_val = value
                    .as_bool()
                    .ok_or_else(|| "Expected boolean value".to_string())?;
                Ok(Eip712FieldValue::from_bool(bool_val))
            }
            Eip712FieldType::Address => {
                let addr_str = value
                    .as_str()
                    .ok_or_else(|| "Expected string value for address".to_string())?;
                Eip712FieldValue::from_address_string(addr_str)
            }
            Eip712FieldType::String => {
                let str_val = value
                    .as_str()
                    .ok_or_else(|| "Expected string value".to_string())?;
                Ok(Eip712FieldValue::from_string(str_val))
            }
            Eip712FieldType::Uint(size) => {
                let bytes = Self::parse_uint_to_min_be(value, *size)?;
                Ok(Eip712FieldValue::from_bytes(bytes))
            }
            Eip712FieldType::Int(size) => {
                let bytes = Self::parse_int_to_min_be(value, *size)?;
                Ok(Eip712FieldValue::from_bytes(bytes))
            }
            Eip712FieldType::FixedBytes(size) => {
                let hex_str = value
                    .as_str()
                    .ok_or_else(|| "Expected hex string for bytes".to_string())?;
                let bytes = hex::decode(hex_str.trim_start_matches("0x"))
                    .map_err(|e| format!("Invalid hex string: {}", e))?;
                if bytes.len() != *size as usize {
                    return Err(format!("Expected {} bytes, got {}", size, bytes.len()));
                }
                Ok(Eip712FieldValue::from_bytes(bytes))
            }
            Eip712FieldType::DynamicBytes => {
                let hex_str = value
                    .as_str()
                    .ok_or_else(|| "Expected hex string for bytes".to_string())?;
                let bytes = hex::decode(hex_str.trim_start_matches("0x"))
                    .map_err(|e| format!("Invalid hex string: {}", e))?;
                Ok(Eip712FieldValue::from_bytes(bytes))
            }
            Eip712FieldType::Custom(_) => {
                // For custom structs, we return an empty value as the struct reference
                Ok(Eip712FieldValue::from_struct())
            }
        }
    }

    /// Parse unsigned integer (uintN) from JSON number or string into minimal big-endian bytes (with range check)
    pub fn parse_uint_to_min_be(value: &Value, size_bytes: u8) -> Result<Vec<u8>, String> {
        let bits: u32 = (size_bytes as u32) * 8;
        // Parse into BigUint
        let big: BigUint = if let Some(u) = value.as_u64() {
            BigUint::from(u)
        } else if let Some(s) = value.as_str() {
            let s = s.trim();
            if s.starts_with("0x") || s.starts_with("0X") {
                let hex_str = &s[2..];
                let bytes = hex::decode(hex_str)
                    .map_err(|e| format!("Invalid hex for uint{}: {}", bits, e))?;
                BigUint::from_bytes_be(&bytes)
            } else {
                BigUint::parse_bytes(s.as_bytes(), 10)
                    .ok_or_else(|| format!("Invalid decimal string for uint{}", bits))?
            }
        } else {
            return Err(format!(
                "Expected number or numeric string for uint{}",
                bits
            ));
        };

        // Range check: 0 <= big < 2^(bits)
        let max = BigUint::one() << bits;
        if big >= max {
            return Err(format!("uint{} value out of range", bits));
        }

        // Minimal big-endian: 0 => [0x00], otherwise trim leading zeros
        if big.is_zero() {
            return Ok(vec![0u8]);
        }
        let mut out = big.to_bytes_be();
        while out.len() > 1 && out[0] == 0 {
            out.remove(0);
        }
        // Still ensure it could fit in size_bytes if needed by device constraints
        if out.len() > size_bytes as usize {
            return Err(format!(
                "uint{} minimal encoding exceeds {} bytes",
                bits, size_bytes
            ));
        }
        Ok(out)
    }

    /// Parse signed integer (intN) from JSON number or string into minimal two's-complement big-endian bytes (with range check)
    fn parse_int_to_min_be(value: &Value, size_bytes: u8) -> Result<Vec<u8>, String> {
        let bits: u32 = (size_bytes as u32) * 8;
        // Parse into BigInt
        let big: BigInt = if let Some(i) = value.as_i64() {
            BigInt::from(i)
        } else if let Some(s) = value.as_str() {
            let s = s.trim();
            // Support optional leading '-'
            if s.starts_with("-0x") || s.starts_with("-0X") {
                let hex_str = &s[3..];
                let bytes = hex::decode(hex_str)
                    .map_err(|e| format!("Invalid hex for int{}: {}", bits, e))?;
                -BigInt::from(BigUint::from_bytes_be(&bytes))
            } else if s.starts_with("0x") || s.starts_with("0X") {
                let hex_str = &s[2..];
                let bytes = hex::decode(hex_str)
                    .map_err(|e| format!("Invalid hex for int{}: {}", bits, e))?;
                BigInt::from(BigUint::from_bytes_be(&bytes))
            } else {
                BigInt::parse_bytes(s.as_bytes(), 10)
                    .ok_or_else(|| format!("Invalid decimal string for int{}", bits))?
            }
        } else {
            return Err(format!("Expected number or numeric string for int{}", bits));
        };

        // Range: -(2^(bits-1)) ..= 2^(bits-1)-1
        let one = BigUint::one();
        let max_pos = (one.clone() << (bits - 1)) - one.clone();
        let min_neg = -BigInt::from(one.clone() << (bits - 1));
        if big < min_neg || big > BigInt::from(max_pos.clone()) {
            return Err(format!("int{} value out of range", bits));
        }

        // Two's complement representation modulo 2^bits
        let modulus = one << bits;
        let as_uint = if big.sign() == Sign::Minus {
            let abs = (-&big).to_biguint().unwrap();
            (&modulus - abs) % &modulus
        } else {
            big.to_biguint().unwrap()
        };
        let mut full = as_uint.to_bytes_be();
        // Left pad to at least 1 byte
        if full.is_empty() {
            full.push(0);
        }
        // Ensure we have at most size_bytes to start with (range already checked)
        if full.len() > size_bytes as usize {
            return Err(format!(
                "int{} minimal encoding exceeds {} bytes",
                bits, size_bytes
            ));
        }
        // Trim redundant sign extension:
        // For negative numbers, while first byte == 0xFF and next byte has MSB 1, drop first byte
        // For non-negative, while first byte == 0x00 and next byte MSB 0, drop first byte
        if big.sign() == Sign::Minus {
            while full.len() > 1 && full[0] == 0xFF && (full[1] & 0x80) == 0x80 {
                full.remove(0);
            }
        } else {
            while full.len() > 1 && full[0] == 0x00 && (full[1] & 0x80) == 0x00 {
                full.remove(0);
            }
        }

        // For negative numbers, padding sign byte to size_bytes
        if big.sign() == Sign::Minus && full.len() < size_bytes as usize {
            let mut pad = vec![0xff; size_bytes as usize - full.len()];
            pad.extend_from_slice(full.as_slice());
            full = pad;
        }

        Ok(full)
    }

    pub fn build_raw_from_schema(
        schema: &TypeSchema,
        value: &serde_json::Value,
    ) -> Result<Vec<Eip712FieldValue>, String> {
        let vals = match schema {
            TypeSchema::Primitive { name: _, ty } => {
                vec![Self::convert_value_to_field_value(value, ty)?]
            }
            TypeSchema::Struct { fields } => {
                if !value.is_object() {
                    return Err("invalid value".to_string());
                }
                let inside_value = value.as_object().expect("success");
                let mut res = vec![];
                for f in fields {
                    let f_value = inside_value.get(&f.name).expect("success");
                    let mut f_res = Self::build_raw_from_schema(&f.ty, f_value)?;
                    res.append(&mut f_res);
                }
                res
            }
            TypeSchema::Array { item } => {
                if !value.is_array() {
                    return Err("invalid value".to_string());
                }
                let inside_value = value.as_array().expect("success");
                let mut res = vec![];
                res.push(Eip712FieldValue {
                    is_array_size: true,
                    value: vec![inside_value.len() as u8],
                });
                for val in inside_value {
                    let mut f_res = Self::build_raw_from_schema(item, val)?;
                    res.append(&mut f_res);
                }
                res
            }
        };
        Ok(vals)
    }

    /// Convert message data to struct implementation
    pub fn convert_message_to_implementation(
        message: &Value,
        primary_type: &str,
        types: &Eip712StructDefinitions,
    ) -> Result<Eip712StructImplementation, String> {
        let type_schema = build_schema(types, &primary_type.to_string())?;
        let values = Self::build_raw_from_schema(&type_schema, message)?;

        Ok(Eip712StructImplementation {
            name: primary_type.to_string(),
            values,
        })
    }

    /// Parse and validate JSON string to EIP-712 typed data
    pub fn parse_json_to_typed_data(json_str: &str) -> Result<Eip712TypedData, String> {
        // Parse JSON
        let json_value: Value =
            from_str(json_str).map_err(|e| format!("Invalid JSON format: {}", e))?;

        // Validate required fields
        if !json_value.is_object() {
            return Err("JSON must be an object".to_string());
        }

        let obj = json_value.as_object().unwrap();

        // Parse domain
        let domain_value = obj
            .get("domain")
            .ok_or_else(|| "Missing 'domain' field".to_string())?;
        let domain: Eip712Domain = Self::parse_domain(domain_value)?;

        // Parse types
        let types_value = obj
            .get("types")
            .ok_or_else(|| "Missing 'types' field".to_string())?;
        let types = Self::parse_types(types_value)?;

        // Parse primary type
        let primary_type: String = obj
            .get("primaryType")
            .ok_or_else(|| "Missing 'primaryType' field".to_string())?
            .as_str()
            .ok_or_else(|| "primaryType must be a string".to_string())?
            .to_string();

        // Parse message
        let message = obj
            .get("message")
            .ok_or_else(|| "Missing 'message' field".to_string())?
            .clone();

        // Validate that primary type exists in types
        if !types.contains_key(&primary_type) {
            return Err(format!(
                "Primary type '{}' not found in types",
                primary_type
            ));
        }

        Ok(Eip712TypedData::new(domain, types, primary_type, message))
    }

    /// Parse domain from JSON value
    fn parse_domain(domain_value: &Value) -> Result<Eip712Domain, String> {
        if !domain_value.is_object() {
            return Err("Domain must be an object".to_string());
        }

        let domain_obj = domain_value.as_object().unwrap();
        let mut domain = Eip712Domain::new();

        if let Some(name) = domain_obj.get("name") {
            if let Some(name_str) = name.as_str() {
                domain = domain.with_name(name_str.to_string());
            }
        }

        if let Some(version) = domain_obj.get("version") {
            if let Some(version_str) = version.as_str() {
                domain = domain.with_version(version_str.to_string());
            }
        }

        if let Some(chain_id) = domain_obj.get("chainId") {
            if let Some(chain_id_num) = chain_id.as_u64() {
                domain = domain.with_chain_id(chain_id_num);
            }
        }

        if let Some(verifying_contract) = domain_obj.get("verifyingContract") {
            if let Some(contract_str) = verifying_contract.as_str() {
                domain = domain.with_verifying_contract(contract_str.to_string());
            }
        }

        if let Some(salt) = domain_obj.get("salt") {
            if let Some(salt_str) = salt.as_str() {
                let salt_bytes = hex::decode(salt_str.trim_start_matches("0x"))
                    .map_err(|e| format!("Invalid salt hex: {}", e))?;
                domain = domain.with_salt(salt_bytes);
            }
        }

        Ok(domain)
    }

    /// Parse types from JSON value
    fn parse_types(types_value: &Value) -> Result<Eip712Types, String> {
        if !types_value.is_object() {
            return Err("Types must be an object".to_string());
        }

        let types_obj = types_value.as_object().unwrap();
        let mut types = Eip712Types::new();

        for (type_name, type_def) in types_obj {
            if !type_def.is_array() {
                return Err(format!("Type '{}' definition must be an array", type_name));
            }

            let fields_array = type_def.as_array().unwrap();
            let mut fields = Vec::new();

            for field_value in fields_array {
                if !field_value.is_object() {
                    return Err(format!("Field in type '{}' must be an object", type_name));
                }

                let field_obj = field_value.as_object().unwrap();

                let name = field_obj
                    .get("name")
                    .ok_or_else(|| format!("Field in type '{}' missing 'name'", type_name))?
                    .as_str()
                    .ok_or_else(|| format!("Field name in type '{}' must be a string", type_name))?
                    .to_string();

                let field_type = field_obj
                    .get("type")
                    .ok_or_else(|| {
                        format!("Field '{}' in type '{}' missing 'type'", name, type_name)
                    })?
                    .as_str()
                    .ok_or_else(|| {
                        format!(
                            "Field type for '{}' in type '{}' must be a string",
                            name, type_name
                        )
                    })?
                    .to_string();

                fields.push(Eip712Field::new(name, field_type));
            }

            types.insert(type_name.clone(), Eip712Struct { fields });
        }

        Ok(types)
    }
}

#[async_trait]
impl<E> SignEip712TypedData<E> for EthApp
where
    E: Exchange + Send + Sync,
    E::Error: std::error::Error,
{
    async fn sign_eip712_typed_data(
        transport: &E,
        path: &BipPath,
        typed_data: &Eip712TypedData,
    ) -> EthAppResult<crate::types::Signature, E::Error> {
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
            EthApp::send_struct_definition(transport, struct_def).await?;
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

        EthApp::activate_filtering(transport).await?;
        EthApp::send_struct_implementation(transport, &domain_impl).await?;

        let struct_implementation = Eip712Converter::convert_message_to_implementation(
            &typed_data.message,
            &typed_data.primary_type,
            &struct_definitions_map,
        )
        .map_err(EthAppError::InvalidEip712Data)?;

        // Send message struct implementation
        EthApp::send_struct_implementation(transport, &struct_implementation).await?;

        // Perform the final signing
        EthApp::sign_eip712_full(transport, path).await
    }

    async fn sign_eip712_from_json(
        transport: &E,
        path: &BipPath,
        json_str: &str,
    ) -> EthAppResult<crate::types::Signature, E::Error> {
        // Parse and validate JSON string
        let typed_data = Eip712Converter::parse_json_to_typed_data(json_str)
            .map_err(EthAppError::InvalidEip712Data)?;

        println!("typed_data: {:?}", &typed_data);

        // Use the existing typed data signing method
        Self::sign_eip712_typed_data(transport, path, &typed_data).await
    }
}

#[cfg(test)]
mod tests {
    use super::{Eip712ArrayLevel, Eip712Converter, Eip712FieldType};

    #[test]
    fn test_parse_field_type() {
        let type_str = "uint256[][]";
        let result = Eip712Converter::parse_field_type(type_str).expect("success");
        assert_eq!(result, Eip712FieldType::Uint(32));
    }

    #[test]
    fn test_parse_array_levels() {
        let type_str = "uint256[][]";
        let result = Eip712Converter::parse_array_levels(type_str).expect("success");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], Eip712ArrayLevel::Dynamic);
        assert_eq!(result[1], Eip712ArrayLevel::Dynamic);

        let type_str = "uint256[][2]";
        let result = Eip712Converter::parse_array_levels(type_str).expect("success");
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], Eip712ArrayLevel::Dynamic);
        assert_eq!(result[1], Eip712ArrayLevel::Fixed(2));
    }

    #[test]
    fn test_int_encode() {
        let val = serde_json::Value::String("-256".to_string());
        let bytes = Eip712Converter::parse_int_to_min_be(&val, 32).expect("success");
        assert_eq!(
            bytes,
            hex::decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00")
                .unwrap()
        );

        let val = serde_json::Value::String("256".to_string());
        let bytes = Eip712Converter::parse_int_to_min_be(&val, 32).expect("success");
        assert_eq!(bytes, hex::decode("0100").unwrap());
    }
}
