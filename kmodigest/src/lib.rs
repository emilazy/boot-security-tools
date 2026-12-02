// SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
//
// SPDX-License-Identifier: BlueOak-1.0.0

//! A tool to produce deterministic Linux kernel module signatures
//! and certificates.

use std::{env, fs, range::Range, str::FromStr as _};

use camino::Utf8PathBuf;
use ecdsa::signature;
use eyre::{WrapErr as _, eyre};
use p384::{
    elliptic_curve::{PrimeField as _, ops::Reduce as _, point::AffineCoordinates as _},
    hash2curve::{self, GroupDigest as _},
};
use sha2::{
    Digest as _,
    digest::{self, consts::U17},
};
use x509_cert::{
    Certificate,
    builder::Builder as _,
    der::{
        self, Encode as _, EncodeValue as _,
        oid::{
            AssociatedOid as _,
            db::{rfc4519, rfc5911},
        },
        referenced::RefToOwned as _,
    },
    spki::{self, SignatureAlgorithmIdentifier as _},
};

#[doc(hidden)]
pub fn main() -> eyre::Result<()> {
    let mut args = env::args();
    let (Some(_), Some(module_path), None) =
        (args.next(), args.next().map(Utf8PathBuf::from), args.next())
    else {
        return Err(eyre!("Usage: {} <MODULE>", env!("CARGO_PKG_NAME")));
    };

    let mut module = fs::read(&module_path)
        .wrap_err_with(|| format!("Failed to read Linux kernel module file {module_path}"))?;
    if module.ends_with(&MODULE_SIGNATURE_MARKER) {
        return Err(eyre!("Module already contains a signature marker"));
    }

    let module_file_name = module_path
        .file_name()
        .expect("module path should have a file name");

    let certificate_der = sign_module(&mut module, module_file_name)?
        .to_der()
        .wrap_err("Failed to encode module certificate to DER")?;

    let certificate_path = module_path.with_added_extension("cer");
    let temp_certificate_path = module_path.with_added_extension("~cer~");
    let temp_module_path = module_path.with_added_extension("~signed~");
    fs::write(&temp_certificate_path, &certificate_der).wrap_err_with(|| {
        format!("Failed to write module certificate to {temp_certificate_path}")
    })?;
    fs::write(&temp_module_path, &module)
        .wrap_err_with(|| format!("Failed to write signed module to {temp_module_path}"))?;
    fs::rename(&temp_certificate_path, &certificate_path)
        .wrap_err_with(|| format!("Failed to rename module certificate to {certificate_path}"))?;
    fs::rename(&temp_module_path, &module_path)
        .wrap_err_with(|| format!("Failed to rename signed module to {module_path}"))?;
    Ok(())
}

/// Appends a deterministic signature to a Linux kernel module and
/// returns the corresponding X.509 certificate.
///
/// # Errors
///
/// Returns an error if [`ModuleCertificate::new`] rejects the module
/// file name, or [`derive_single_message_verification_key`] fails.
fn sign_module(module: &mut Vec<u8>, module_file_name: &str) -> eyre::Result<Certificate> {
    let (verification_key, signature) = derive_single_message_verification_key(module).wrap_err(
        "Congratulations, you either won the ~2⁻³⁸¹ lottery or broke \
        the preimage resistance of SHA‐384",
    )?;
    let certificate = make_module_certificate(module_file_name, &verification_key)
        .wrap_err("Failed to create module certificate")?;
    append_module_signature(module, &signature, &certificate);
    Ok(certificate)
}

/// Derives a deterministic single‐message ECDSA secp384r1 verification
/// key and signature.
///
/// See the README for the full cryptographic details.
///
/// # Errors
///
/// Returns an error if you break the preimage resistance of SHA‐384,
/// or the message hits a uniformly‐distributed ~2<sup>−381</sup>
/// failure case.
fn derive_single_message_verification_key(
    msg: &[u8],
) -> signature::Result<(p384::ecdsa::VerifyingKey, p384::ecdsa::Signature)> {
    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    let r_point = p384::NistP384::hash_from_bytes(
        &[msg],
        &[b"KMODIGEST-V1-R-", p384::NistP384::HASH_TO_CURVE_ID],
    )
    .expect("input lengths should be valid")
    .to_affine();
    let r = p384::Scalar::reduce(&r_point.x());

    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    let s: p384::Scalar = hash2curve::hash_to_scalar::<
        p384::NistP384,
        <p384::NistP384 as hash2curve::GroupDigest>::ExpandMsg,
        <p384::NistP384 as hash2curve::MapToCurve>::Length,
    >(
        &[msg],
        &[b"KMODIGEST-V1-S-", p384::NistP384::HASH_TO_CURVE_ID],
    )
    .expect("input lengths should be valid");

    let signature = p384::ecdsa::Signature::from_scalars(r, s)?;
    let verification_key = p384::ecdsa::VerifyingKey::recover_from_msg(
        msg,
        &signature,
        ecdsa::RecoveryId::new(r_point.y_is_odd().into(), r.to_repr() != r_point.x()),
    )?;
    Ok((verification_key, signature))
}

/// Creates a fixed‐size X.509 certificate for a Linux kernel module
/// file name and verification key.
///
/// # Errors
///
/// Returns an error if [`ModuleCertificate::new`] rejects the module
/// file name.
fn make_module_certificate(
    module_file_name: &str,
    verification_key: &p384::ecdsa::VerifyingKey,
) -> eyre::Result<Certificate> {
    let profile = ModuleCertificate::new(module_file_name)?;

    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    let subject_public_key_info = spki::SubjectPublicKeyInfo::from_key(verification_key)
        .expect("ECDSA secp384r1 key should successfully produce a `SubjectPublicKeyInfo`");

    let build = |serial_digest: digest::Output<sha2::Sha256>, padding_len: der::Length| {
        let mut serial_bytes: [u8; 17] = serial_digest.split::<U17>().0.into();
        // Ensure that the serial number is a positive 135‐bit integer
        // with the high bit set, so that it encodes to exactly
        // 17 bytes.
        serial_bytes[0] &= 0x7F;
        serial_bytes[0] |= 0x40;
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        let serial_number = x509_cert::serial_number::SerialNumber::new(&serial_bytes)
            .expect("positive 17‐byte serial number should be valid");

        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        x509_cert::builder::CertificateBuilder::new(
            profile.clone(),
            serial_number,
            CERTIFICATE_VALIDITY,
            subject_public_key_info.clone(),
        )
        .expect("`CertificateBuilder::new` parameters should be valid")
        .build(&ZeroPaddingSigner { len: padding_len })
        .expect("certificate should build successfully")
    };

    let precertificate = build(sha2::Sha256::digest([]), der::Length::new(0));
    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    let precertificate_contents_der_len = precertificate
        .value_len()
        .expect("precertificate should encode successfully");
    // Because of DER length encoding, this is only valid for
    // 0 bytes ≤ NUL padding bytes < 127 bytes. Thankfully, the encoded
    // `TBSCertificate` DER is always long enough that this
    // doesn’t matter.
    let required_padding = CERTIFICATE_CONTENTS_LEN.saturating_sub(precertificate_contents_der_len);
    let certificate = build(
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        precertificate
            .hash::<sha2::Sha256>()
            .expect("precertificate should hash successfully"),
        required_padding,
    );
    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    {
        assert_eq!(
            certificate.value_len(),
            Ok(CERTIFICATE_CONTENTS_LEN),
            "certificate contents DER encoding should match expected size"
        );
    }
    Ok(certificate)
}

/// The target length in bytes of the DER encoding of our X.509
/// `Certificate` contents.
///
/// The kernel only accepts built‐in certificates with three `SEQUENCE`
/// length bytes (256 bytes ≤ encoded contents length < 2<sup>16</sup>
/// bytes). We produce certificates of a fixed size, padding as
/// necessary, to simplify calculating the required
/// `SYSTEM_EXTRA_CERTIFICATE_SIZE`.
const CERTIFICATE_CONTENTS_LEN: der::Length = der::Length::new(286);

/// A validity period spanning the Unix epoch through the end of 2049.
///
/// This is chosen to use the earliest `notBefore` time supported by the
/// kernel and [`x509_cert`], and the latest `notAfter` time that can be
/// encoded with the shorter ASN.1 `UTCTime` format.
///
/// The kernel does not enforce certificate validity times beyond
/// checking that signature timestamps are within the corresponding
/// certificate’s validity period, so this is largely a formality.
const CERTIFICATE_VALIDITY: x509_cert::time::Validity = {
    let Ok(not_before) = der::DateTime::new(1970, 1, 1, 0, 0, 0) else {
        panic!("the Unix epoch should be a valid `DateTime`");
    };
    let Ok(not_after) = der::DateTime::new(2049, 12, 31, 23, 59, 59) else {
        panic!("2049-12-31T23:59:59Z should be a valid `DateTime`");
    };
    // We can only construct `x509_cert::time::Time` values in constant
    // contexts using `x509_cert::time::Time::GeneralTime`, but they
    // get normalized to ASN.1 `UTCTime` during certificate building.
    x509_cert::time::Validity::new(
        x509_cert::time::Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(not_before)),
        x509_cert::time::Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(not_after)),
    )
};

/// An X.509 certificate builder profile for fixed‐size per‐module
/// certificates.
#[derive(Clone)]
struct ModuleCertificate {
    /// The certificate subject name.
    subject: x509_cert::name::Name,
}

impl ModuleCertificate {
    /// Create an X.509 certificate builder profile for the given Linux
    /// kernel module file name.
    ///
    /// # Errors
    ///
    /// Returns an error if the module file name is too long or doesn’t
    /// end in `.ko`.
    fn new(module_file_name: &str) -> eyre::Result<Self> {
        if !module_file_name
            .strip_suffix(".ko")
            .is_some_and(|module_name| MODULE_NAME_LEN_RANGE.contains(&module_name.len()))
        {
            return Err(eyre!("Invalid module file name: {module_file_name:?}"));
        }
        let common_name_attr = x509_cert::attr::AttributeTypeAndValue {
            oid: rfc4519::CN,
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            value: der::asn1::Utf8StringRef::new(module_file_name)
                .expect("module file name length should already be validated")
                .into(),
        };
        Ok(Self {
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            subject: x509_cert::name::Name::from_str(&common_name_attr.to_string()).expect(
                "RFC 4514 serialization of `AttributeTypeAndValue` should be valid for a `Name`",
            ),
        })
    }
}

/// The range of valid Linux kernel module name lengths.
const MODULE_NAME_LEN_RANGE: Range<usize> = {
    /// Per [`<linux/module.h>`] and [`<linux/moduleparam.h>`].
    ///
    /// [`<linux/module.h>`]:
    /// <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/module.h?h=v7.2#n36>
    ///
    /// [`<linux/moduleparam.h>`]:
    /// <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/moduleparam.h?h=v7.2#n19>
    ///
    /// We use `size_of::<u64>()` unconditionally as opposed to
    /// `size_of::<std::ffi::c_ulong>()` because any module name relying
    /// on the higher length limit for 32‐bit is a portability nightmare
    /// and would cut into our certificate size budget anyway.
    const MODULE_NAME_LEN: usize = 64 - size_of::<u64>();

    Range {
        // Empty module names are technically allowed by the kernel as
        // long as sysfs is disabled…
        start: 0,
        // This is deliberately a half‐open range, as the kernel
        // `MODULE_NAME_LEN` is used to size buffers and hence includes
        // space for the terminating NUL byte.
        end: MODULE_NAME_LEN,
    }
};

impl x509_cert::builder::Profile for ModuleCertificate {
    fn get_issuer(&self, _subject: &x509_cert::name::Name) -> x509_cert::name::Name {
        x509_cert::name::Name::from_str("CN=ko").expect("`CN=ko` should be a valid X.501 Name")
    }

    fn get_subject(&self) -> x509_cert::name::Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(vec![])
    }
}

/// A fake “signer” that returns signatures consisting of a fixed
/// number of `NUL` bytes.
#[derive(Debug, Clone, Copy)]
struct ZeroPaddingSigner {
    /// The number of `NUL` bytes.
    len: der::Length,
}

impl signature::Keypair for ZeroPaddingSigner {
    type VerifyingKey = Self;

    fn verifying_key(&self) -> Self::VerifyingKey {
        *self
    }
}

impl signature::Signer<ZeroPaddingSignature> for ZeroPaddingSigner {
    fn try_sign(&self, _msg: &[u8]) -> Result<ZeroPaddingSignature, signature::Error> {
        Ok(ZeroPaddingSignature { len: self.len })
    }
}

impl spki::SignatureAlgorithmIdentifier for ZeroPaddingSigner {
    type Params = der::AnyRef<'static>;

    /// We use `ecdsa-with-SHA1` to identify the algorithm used to sign
    /// our certificates, because it takes the fewest bytes to encode of
    /// any signature algorithm accepted by the Linux kernel’s X.509
    /// certificate parser. Since our certificates are trust roots
    /// loaded directly into the kernel’s built‐in keyring and the
    /// “signatures” are invalid NUL‐byte padding that are never used,
    /// this has no practical effect other than keeping our certificate
    /// size budget down.
    ///
    /// Note that this is *not* the algorithm used for the signatures
    /// issued by the subject public key of the certificates; that’s
    /// [`p384::ecdsa::SigningKey::SIGNATURE_ALGORITHM_IDENTIFIER`],
    /// which uses SHA‐384. The scheme in no way relies on the security
    /// of SHA‐1 or uses SHA‐1 digests.
    const SIGNATURE_ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifier<Self::Params> =
        spki::AlgorithmIdentifier {
            oid: ECDSA_WITH_SHA_1,
            parameters: None,
        };
}

/// The object identifier `ecdsa-with-SHA1` from
/// [Section 6 of RFC 5912].
///
/// [Section 6 of RFC 5912]:
/// <https://www.rfc-editor.org/info/rfc5912/#section-6>
const ECDSA_WITH_SHA_1: der::oid::ObjectIdentifier =
    der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");

impl spki::EncodePublicKey for ZeroPaddingSigner {
    fn to_public_key_der(&self) -> spki::Result<der::Document> {
        Ok(der::Document::encode_msg(&spki::SubjectPublicKeyInfo {
            algorithm: Self::SIGNATURE_ALGORITHM_IDENTIFIER,
            // This is never actually used in the final certificate, so
            // we just return a dummy subject public key.
            subject_public_key: der::asn1::BitString::from_bytes(&[])
                .expect("empty `BIT STRING` should be valid"),
        })?)
    }
}

/// A fake “signature” consisting entirely of `NUL` bytes.
struct ZeroPaddingSignature {
    /// The number of `NUL` bytes.
    len: der::Length,
}

impl spki::SignatureBitStringEncoding for ZeroPaddingSignature {
    fn to_bitstring(&self) -> der::Result<der::asn1::BitString> {
        Ok(der::asn1::BitString::new(
            0,
            vec![
                0;
                self.len
                    .try_into()
                    .expect("`der::Length` should fit in `usize`")
            ],
        )
        .expect("`BIT STRING` sized by `der::Length` should be valid"))
    }
}

/// Appends a signature block to a Linux kernel module.
fn append_module_signature(
    module: &mut Vec<u8>,
    signature: &p384::ecdsa::Signature,
    signer: impl Into<cms::signed_data::SignerIdentifier>,
) {
    let signer_info = cms::signed_data::SignerInfo {
        version: cms::content_info::CmsVersion::V1,
        sid: signer.into(),
        digest_alg: DIGEST_ALGORITHM_IDENTIFIER,
        signed_attrs: None,
        signature_algorithm: p384::ecdsa::SigningKey::SIGNATURE_ALGORITHM_IDENTIFIER.ref_to_owned(),
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        signature: cms::signed_data::SignatureValue::new(signature.to_der())
            .expect("signature should be a valid length"),
        unsigned_attrs: None,
    };

    let signed_data = cms::signed_data::SignedData {
        version: cms::content_info::CmsVersion::V1,
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        digest_algorithms: [DIGEST_ALGORITHM_IDENTIFIER]
            .try_into()
            .expect("single‐element `SetOfVec` should be valid"),
        encap_content_info: cms::signed_data::EncapsulatedContentInfo {
            econtent_type: rfc5911::ID_DATA,
            econtent: None,
        },
        certificates: None,
        crls: None,
        signer_infos: cms::signed_data::SignerInfos(
            #[expect(clippy::missing_panics_doc, reason = "invariant")]
            [signer_info]
                .try_into()
                .expect("single‐element `SetOfVec` should be valid"),
        ),
    };

    let content_info = cms::content_info::ContentInfo {
        content_type: rfc5911::ID_SIGNED_DATA,
        #[expect(clippy::missing_panics_doc, reason = "invariant")]
        content: der::Any::encode_from(&signed_data)
            .expect("`SignedData` should encode successfully"),
    };

    #[expect(clippy::missing_panics_doc, reason = "invariant")]
    let der_len = content_info
        .encode_to_vec(module)
        .expect("`ContentInfo` should encode to valid DER");
    // This is a `struct module_signature`, per
    // [`<linux/module_signature.h>`].
    //
    // [`<linux/module_signature.h>`]:
    // <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/module_signature.h?h=v7.2#n35>
    module.extend([0, 0, MODULE_SIGNATURE_TYPE_PKCS7, 0, 0, 0, 0, 0]);
    module.extend(u32::from(der_len).to_be_bytes());
    module.extend(MODULE_SIGNATURE_MARKER);
}

/// An X.509 `AlgorithmIdentifier` for the digest algorithm used for
/// the signatures.
///
/// This is the recommended digest algorithm for use with secp384r1
/// per [Section 4 of RFC 5480], i.e. SHA‐384.
///
/// [Section 4 of RFC 5480]:
/// <https://www.rfc-editor.org/info/rfc5480/#section-4>
const DIGEST_ALGORITHM_IDENTIFIER: spki::AlgorithmIdentifierOwned =
    spki::AlgorithmIdentifierOwned {
        oid: <p384::NistP384 as ecdsa::DigestAlgorithm>::Digest::OID,
        parameters: None,
    };

/// Per [`<linux/module_signature.h>`].
///
/// [`<linux/module_signature.h>`]:
/// <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/module_signature.h?h=v7.2#n17>
const MODULE_SIGNATURE_MARKER: [u8; 28] = *b"~Module signature appended~\n";

/// Per [`<linux/module_signature.h>`].
///
/// [`<linux/module_signature.h>`]:
/// <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/module_signature.h?h=v7.2#n20>
const MODULE_SIGNATURE_TYPE_PKCS7: u8 = 2;

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "tests panic by assertion; that is their job"
)]
#[expect(clippy::panic, reason = "tests are not production code")]
mod tests {
    use std::{collections::HashSet, iter};

    use ecdsa::signature::Verifier as _;
    use p384::pkcs8::DecodePublicKey as _;
    use x509_cert::der::{Decode as _, referenced::OwnedToRef as _};

    use super::*;

    #[test]
    fn known_answer() {
        const TEST_MODULE_PAYLOAD: &[u8] = b"Test module";
        let mut module = TEST_MODULE_PAYLOAD.to_vec();
        let certificate =
            sign_module(&mut module, "test.ko").expect("module should sign successfully");
        let certificate_der = certificate
            .to_der()
            .expect("module certificate should encode successfully");
        assert_eq!(
            module
                .strip_prefix(TEST_MODULE_PAYLOAD)
                .expect("module payload should be retained"),
            [
                0x30, 0x81, 0xDF, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
                0xA0, 0x81, 0xD1, 0x30, 0x81, 0xCE, 0x02, 0x01, 0x01, 0x31, 0x0D, 0x30, 0x0B, 0x06,
                0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x30, 0x0B, 0x06, 0x09,
                0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0x31, 0x81, 0xAC, 0x30, 0x81,
                0xA9, 0x02, 0x01, 0x01, 0x30, 0x22, 0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03,
                0x55, 0x04, 0x03, 0x0C, 0x02, 0x6B, 0x6F, 0x02, 0x11, 0x58, 0x19, 0x3C, 0xE5, 0x7B,
                0x83, 0xEC, 0x5E, 0x96, 0x41, 0xCA, 0x99, 0xA1, 0xA3, 0x5A, 0x26, 0x20, 0x30, 0x0B,
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x30, 0x0A, 0x06,
                0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03, 0x04, 0x67, 0x30, 0x65, 0x02,
                0x30, 0x36, 0xBC, 0x63, 0xE4, 0x5D, 0xB5, 0x6C, 0x4D, 0xE6, 0xAA, 0xA7, 0x3D, 0x8B,
                0x50, 0x42, 0x67, 0xD0, 0xEB, 0x6D, 0x53, 0x09, 0xE4, 0x2E, 0xE9, 0x2F, 0x39, 0x05,
                0x2B, 0xB9, 0xC4, 0xC1, 0xE7, 0x37, 0x04, 0x6F, 0xE0, 0xCB, 0x92, 0xBE, 0x54, 0xFB,
                0xE3, 0x12, 0x3D, 0x0B, 0x38, 0xF5, 0x81, 0x02, 0x31, 0x00, 0xB1, 0x39, 0x94, 0x15,
                0xD4, 0xA7, 0x22, 0xD6, 0x37, 0x5C, 0x59, 0x64, 0x00, 0x34, 0x5D, 0x79, 0xBE, 0x43,
                0x4C, 0xF5, 0x09, 0xBE, 0xD5, 0xCD, 0x27, 0x7D, 0x95, 0xAD, 0x3B, 0xCC, 0xDF, 0x9A,
                0xD0, 0x7A, 0x61, 0x8A, 0xFA, 0x73, 0x15, 0xAB, 0x85, 0x32, 0xFD, 0x09, 0xFA, 0x4F,
                0xFE, 0x50, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE2,
                0x7E, 0x4D, 0x6F, 0x64, 0x75, 0x6C, 0x65, 0x20, 0x73, 0x69, 0x67, 0x6E, 0x61, 0x74,
                0x75, 0x72, 0x65, 0x20, 0x61, 0x70, 0x70, 0x65, 0x6E, 0x64, 0x65, 0x64, 0x7E, 0x0A,
            ],
            "appended module signature should match expected value",
        );
        assert_eq!(
            certificate_der,
            [
                0x30, 0x82, 0x01, 0x1E, 0x30, 0x81, 0xD9, 0x02, 0x11, 0x58, 0x19, 0x3C, 0xE5, 0x7B,
                0x83, 0xEC, 0x5E, 0x96, 0x41, 0xCA, 0x99, 0xA1, 0xA3, 0x5A, 0x26, 0x20, 0x30, 0x09,
                0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01, 0x30, 0x0D, 0x31, 0x0B, 0x30,
                0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, 0x6B, 0x6F, 0x30, 0x1E, 0x17, 0x0D,
                0x37, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17,
                0x0D, 0x34, 0x39, 0x31, 0x32, 0x33, 0x31, 0x32, 0x33, 0x35, 0x39, 0x35, 0x39, 0x5A,
                0x30, 0x12, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07, 0x74,
                0x65, 0x73, 0x74, 0x2E, 0x6B, 0x6F, 0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86,
                0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62,
                0x00, 0x04, 0x5B, 0xFC, 0x19, 0xDB, 0x07, 0xEC, 0x86, 0x13, 0x22, 0x4D, 0x38, 0x88,
                0x0E, 0x23, 0xB5, 0xD4, 0x0C, 0x4D, 0x98, 0xE7, 0x96, 0x77, 0x6B, 0x32, 0xE6, 0x0A,
                0xF8, 0x0D, 0x69, 0x75, 0x66, 0xA7, 0xD7, 0xCF, 0x74, 0x11, 0x1E, 0x16, 0xB9, 0xD5,
                0x16, 0x81, 0x25, 0x0D, 0xC5, 0x11, 0x9D, 0x6D, 0x90, 0x6A, 0x3F, 0x16, 0x73, 0x5F,
                0x8B, 0x04, 0xE0, 0x81, 0x26, 0x53, 0x7B, 0x7D, 0xBB, 0x26, 0xE7, 0x35, 0x6C, 0xD0,
                0xA9, 0xC7, 0x95, 0x90, 0xF1, 0xDF, 0x50, 0x7D, 0x99, 0x39, 0x75, 0xE0, 0x79, 0x5A,
                0xA3, 0xD0, 0xB6, 0x5F, 0xB0, 0x67, 0x57, 0x8D, 0xC3, 0x2E, 0xFC, 0x61, 0x63, 0xAD,
                0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01, 0x03, 0x35, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            "module certificate should match expected value",
        );
    }

    #[test]
    fn module_signing() {
        const CERTIFICATE_COUNT: usize = 12_000;
        let mut certificates = HashSet::with_capacity(CERTIFICATE_COUNT);
        for (i, len) in MODULE_NAME_LEN_RANGE
            .iter()
            .cycle()
            .take(CERTIFICATE_COUNT)
            .enumerate()
        {
            let mut module = format!("Test module #{i}").into_bytes();
            let module_file_name: String = iter::repeat_n('a', len).chain(".ko".chars()).collect();
            let certificate = sign_module(&mut module, &module_file_name)
                .expect("module should sign successfully");
            let unique_signer_identifier = certificates.insert(
                der::Any::encode_from(&cms::signed_data::SignerIdentifier::from(&certificate))
                    .expect("`SignerIdentifier` should encode successfully"),
            );
            assert!(
                unique_signer_identifier,
                "serial numbers with 134 bits of entropy should not collide",
            );
            assert_module_signature(&module, &certificate);
        }
    }

    fn assert_module_signature(module: &[u8], certificate: &Certificate) {
        let (module, sig) = (|| {
            let (module, &MODULE_SIGNATURE_MARKER) = module.split_last_chunk()? else {
                return None;
            };
            let (module, &sig_len) = module.split_last_chunk()?;
            let sig_len = u32::from_be_bytes(sig_len);
            let (module, [0, 0, MODULE_SIGNATURE_TYPE_PKCS7, 0, 0, 0, 0, 0]) =
                module.split_last_chunk()?
            else {
                return None;
            };
            Some(
                module
                    .len()
                    .checked_sub(usize::try_from(sig_len).expect("`u32` should fit in `usize`"))
                    .and_then(|msg_len| module.split_at_checked(msg_len))
                    .expect("signed module contents should be at least `sig_len` long"),
            )
        })()
        .expect("signed module should end with valid signature information");

        let cms::content_info::ContentInfo {
            content_type: rfc5911::ID_SIGNED_DATA,
            content,
        } = cms::content_info::ContentInfo::decode(
            &mut der::SliceReader::new(sig).expect("`sig_len` should be a valid DER length"),
        )
        .expect("module signature should be a valid `ContentInfo` structure")
        else {
            panic!("module signature `ContentInfo` did not match expected format");
        };

        let cms::signed_data::SignedData {
            version: cms::content_info::CmsVersion::V1,
            digest_algorithms,
            encap_content_info:
                cms::signed_data::EncapsulatedContentInfo {
                    econtent_type: rfc5911::ID_DATA,
                    econtent: None,
                },
            certificates: None,
            crls: None,
            signer_infos,
        } = content
            .decode_as()
            .expect("module signature content should decode as `SignedData`")
        else {
            panic!("module signature `SignedData` did not match expected format");
        };
        assert_eq!(
            digest_algorithms.into_vec(),
            [DIGEST_ALGORITHM_IDENTIFIER],
            "module signature digest algorithms should match expected algorithm",
        );

        let [
            cms::signed_data::SignerInfo {
                version: cms::content_info::CmsVersion::V1,
                sid,
                digest_alg: DIGEST_ALGORITHM_IDENTIFIER,
                signed_attrs: None,
                signature_algorithm,
                signature,
                unsigned_attrs: None,
            },
        ]: [_; 1] = signer_infos
            .0
            .into_vec()
            .try_into()
            .expect("module signature should have a single `SignerInfo`")
        else {
            panic!("module signature `SignerInfo` did not match expected format");
        };
        assert_eq!(
            sid,
            certificate.into(),
            "module signature `SignerIdentifier` should match certificate",
        );
        assert_eq!(
            signature_algorithm.owned_to_ref(),
            p384::ecdsa::SigningKey::SIGNATURE_ALGORITHM_IDENTIFIER,
            "module signature algorithm should be ECDSA secp384r1",
        );
        let signature = p384::ecdsa::Signature::from_der(signature.as_bytes())
            .expect("module signature payload should be a valid ECDSA secp384r1 signature");
        p384::ecdsa::VerifyingKey::from_public_key_der(
            &certificate
                .tbs_certificate()
                .subject_public_key_info()
                .to_der()
                .expect("certificate subject public key info should encode successfully"),
        )
        .expect("certificate subject public key info should decode successfully")
        .verify(module, &signature)
        .expect("module signature should be valid");
    }
}
