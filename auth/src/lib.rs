pub mod client;
pub mod crypto;

/// Account identity shared by the device client and the issuer.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AccountEmail {
    pub provider: String,
    pub email: String,
    pub verified: bool,
}
