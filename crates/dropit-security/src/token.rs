// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/crypto/token.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use crate::{hash, util};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::spki::der::zeroize::Zeroizing;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey, DecodePublicKey as EdDecodePublicKey, EncodePrivateKey,
    EncodePublicKey as EdEncodePublicKey,
};
use ed25519_dalek::{Signer as EdSigner, Verifier as EdVerifier};
use rsa::pkcs8::{DecodePublicKey as RsaDecodePublicKey, EncodePublicKey as RsaEncodePublicKey};
use rsa::signature::Verifier as RsaVerifier;

pub struct SigningTokenKey {
    inner: ed25519_dalek::SigningKey,
}

impl SigningTokenKey {
    pub fn to_verifying_key(&self) -> Box<dyn VerifyingTokenKey> {
        Box::new(Ed25519VerifyingKey {
            inner: self.inner.verifying_key(),
        })
    }
}

pub trait VerifyingTokenKey {
    fn verify(&self, msg: &[u8], signature: &[u8]) -> anyhow::Result<()>;
    fn to_der(&self) -> anyhow::Result<Vec<u8>>;
    fn signature_method(&self) -> &'static str;
}

struct Ed25519VerifyingKey {
    inner: ed25519_dalek::VerifyingKey,
}

struct RsaPssVerifyingKey {
    inner: rsa::pss::VerifyingKey<rsa::sha2::Sha256>,
}

impl VerifyingTokenKey for Ed25519VerifyingKey {
    fn verify(&self, msg: &[u8], signature: &[u8]) -> anyhow::Result<()> {
        let signature = ed25519_dalek::Signature::from_slice(signature)?;
        self.inner.verify(msg, &signature)?;
        Ok(())
    }

    fn to_der(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.inner.to_public_key_der()?.into_vec())
    }

    fn signature_method(&self) -> &'static str {
        "ed25519"
    }
}

impl VerifyingTokenKey for RsaPssVerifyingKey {
    fn verify(&self, msg: &[u8], signature: &[u8]) -> anyhow::Result<()> {
        let signature = rsa::pss::Signature::try_from(signature)?;
        self.inner.verify(msg, &signature)?;
        Ok(())
    }

    fn to_der(&self) -> anyhow::Result<Vec<u8>> {
        Ok(self.inner.to_public_key_der()?.into_vec())
    }

    fn signature_method(&self) -> &'static str {
        "rsa-pss"
    }
}

pub fn generate_key() -> SigningTokenKey {
    let mut csprng = rand::rng();
    SigningTokenKey {
        inner: ed25519_dalek::SigningKey::generate(&mut csprng),
    }
}

pub fn export_private_key(key: &SigningTokenKey) -> anyhow::Result<Zeroizing<String>> {
    Ok(key.inner.to_pkcs8_pem(LineEnding::LF)?)
}

pub fn parse_private_key(private_key: &str) -> anyhow::Result<SigningTokenKey> {
    let parsed = ed25519_dalek::SigningKey::from_pkcs8_pem(private_key)?;
    Ok(SigningTokenKey { inner: parsed })
}

pub fn export_public_key(key: &SigningTokenKey) -> anyhow::Result<String> {
    Ok(key.inner.verifying_key().to_public_key_pem(LineEnding::LF)?)
}

pub fn parse_public_key(
    public_key: &str,
    identifier: &str,
) -> anyhow::Result<Box<dyn VerifyingTokenKey + Send>> {
    Ok(match identifier {
        "ed25519" => Box::new(Ed25519VerifyingKey {
            inner: ed25519_dalek::VerifyingKey::from_public_key_pem(public_key)?,
        }),
        "rsa-pss" => Box::new(RsaPssVerifyingKey {
            inner: {
                let public_key = rsa::RsaPublicKey::from_public_key_pem(public_key)?;
                rsa::pss::VerifyingKey::new(public_key)
            },
        }),
        _ => return Err(anyhow::anyhow!("Unsupported key type")),
    })
}

pub fn generate_token_timestamp(key: &SigningTokenKey) -> anyhow::Result<String> {
    let salt = util::unix_timestamp_u64()?.to_le_bytes();
    generate_token_nonce(key, &salt)
}

pub fn generate_token_nonce(key: &SigningTokenKey, salt: &[u8]) -> anyhow::Result<String> {
    let digest = {
        let public_key = key.inner.verifying_key().to_public_key_der()?;
        let hash_input = [public_key.as_bytes(), salt].concat();
        hash::sha256(&hash_input)
    };
    let signature = key.inner.sign(&digest);

    Ok(format!(
        "sha256.{}.{}.ed25519.{}",
        util::b64_encode(&digest),
        util::b64_encode(salt),
        util::b64_encode(signature.to_bytes())
    ))
}

pub fn verify_token_timestamp(public_key: &dyn VerifyingTokenKey, token: &str) -> bool {
    verify_token_with_result(public_key, token, |salt| {
        if salt.len() != 8 {
            return Err(anyhow::anyhow!("Invalid salt length"));
        }
        let ts = u64::from_le_bytes(salt.try_into()?);
        let now_seconds = util::unix_timestamp_u64()?;
        // Avoid underflow if peer clock is slightly ahead.
        if now_seconds.saturating_sub(ts) > 60 * 60 || ts.saturating_sub(now_seconds) > 5 * 60 {
            return Err(anyhow::anyhow!("Token timestamp expired or too far ahead"));
        }
        Ok(())
    })
    .is_ok()
}

pub fn verify_token_nonce(public_key: &dyn VerifyingTokenKey, token: &str, nonce: &[u8]) -> bool {
    verify_token_with_result(public_key, token, |salt| {
        if salt != nonce {
            return Err(anyhow::anyhow!("Invalid nonce"));
        }
        Ok(())
    })
    .is_ok()
}

pub fn verify_token_with_result(
    public_key: &dyn VerifyingTokenKey,
    token: &str,
    verify_salt: impl Fn(&[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() < 5 {
        return Err(anyhow::anyhow!("Invalid structure"));
    }
    let [hash_method, hash_base64, salt_base64, sign_method, signature_base64] =
        [parts[0], parts[1], parts[2], parts[3], parts[4]];

    if hash_method != "sha256" {
        return Err(anyhow::anyhow!("Invalid hash method"));
    }
    if sign_method != public_key.signature_method() {
        return Err(anyhow::anyhow!("Invalid sign method"));
    }

    let salt_bytes = util::b64_decode(salt_base64)?;
    verify_salt(&salt_bytes)?;

    let digest = {
        let public_key_der = public_key.to_der()?;
        let hash_input = [public_key_der.as_slice(), &salt_bytes].concat();
        hash::sha256(&hash_input)
    };
    if util::b64_encode(&digest) != hash_base64 {
        return Err(anyhow::anyhow!("Hash mismatch"));
    }

    let signature = util::b64_decode(signature_base64)
        .map_err(|_| anyhow::anyhow!("Invalid signature base64 encoding"))?;
    public_key
        .verify(&digest, &signature)
        .map_err(|_| anyhow::anyhow!("Invalid signature"))?;

    Ok(())
}
