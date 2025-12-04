/// APDU instruction codes for Ethereum application
pub mod ins {
    /// SIGN ETH PERSONAL MESSAGE
    pub const SIGN_ETH_PERSONAL_MESSAGE: u8 = 0x04;

    pub const SIGN_ETH_EIP712: u8 = 0x0A;

    pub const EIP712_SEND_STRUCT_DEFINITION: u8 = 0x0B;

    pub const EIP712_SEND_STRUCT_IMPLEMENTATION: u8 = 0x0C;

    // pub const EIP712_FILTERING: u8 = 0x0D;
}

/// P1 parameter constants for SIGN ETH PERSONAL MESSAGE
pub mod p2_sign_message {
    // P2 for last APDU to receive.
    pub const P2_SIGN_TX_LAST: u8 = 0x00;
    // P2 for more APDU to receive.
    pub const P2_SIGN_TX_MORE: u8 = 0x80;
}
