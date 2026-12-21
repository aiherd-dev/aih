use aih_ohttp::Keys;
use sha2::Sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityKind {
    FileShare,
    Expose,
}
impl CapabilityKind {
    pub fn derive_keys(self, capability: &[u8]) -> Keys {
        let salt: &[u8] = match self {
            Self::FileShare => b"aiherd/share/v1",
            Self::Expose => b"aiherd/expose/v1",
        };
        let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), capability);
        let mut psk = [0; 32];
        let mut id = [0; 12];
        hk.expand(b"hpke-psk", &mut psk).unwrap();
        hk.expand(b"hpke-psk-id", &mut id).unwrap();
        Keys::psk_only(psk, id)
    }
}
#[cfg(feature = "gateway")]
mod gateway;
#[cfg(feature = "gateway")]
pub use gateway::*;
