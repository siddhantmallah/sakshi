//! Post-quantum signatures: ML-DSA-44 (FIPS 204, formerly Dilithium2).
//!
//! Sakshi uses them only in *hybrid* mode: every signature is made twice,
//! once with Ed25519 and once with ML-DSA, over the same transcript. A
//! forger has to break both. Ed25519 protects against an undiscovered flaw
//! in the young lattice scheme; ML-DSA protects against a future quantum
//! computer.

use ml_dsa::signature::{Signer, Verifier};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, SigningKey, VerifyingKey};

pub const PQ_PK_BYTES: usize = 1312;
pub const PQ_SIG_BYTES: usize = 2420;

pub struct PqKey(SigningKey<MlDsa44>);

impl PqKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        PqKey(SigningKey::<MlDsa44>::from_seed(&(*seed).into()))
    }

    pub fn public(&self) -> Vec<u8> {
        let vk: &VerifyingKey<MlDsa44> = self.0.as_ref();
        vk.encode().as_slice().to_vec()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let sig: Signature<MlDsa44> = self.0.sign(msg);
        sig.encode().as_slice().to_vec()
    }
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<MlDsa44>::try_from(pk) else {
        return false;
    };
    let Ok(sig) = Signature::<MlDsa44>::try_from(sig) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&enc).verify(msg, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let k = PqKey::from_seed(&[7; 32]);
        let (pk, sig) = (k.public(), k.sign(b"hi"));
        assert_eq!((pk.len(), sig.len()), (PQ_PK_BYTES, PQ_SIG_BYTES));
        assert!(verify(&pk, b"hi", &sig));
        assert!(!verify(&pk, b"ho", &sig));
        assert!(!verify(&pk[1..], b"hi", &sig));
    }
}
