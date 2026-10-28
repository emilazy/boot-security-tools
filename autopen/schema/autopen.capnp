# SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>
#
# SPDX-License-Identifier: BlueOak-1.0.0

@0x84bf4b5f6bdc07b4;

interface Signer {
    # Access to a cryptographic signing key.

    sign @0 (message :Data) -> (signature :Data);
    # Signs a message and returns a detached signature.
}

struct VerificationKey {
    # A persisted verification key.

    union {
        rsa3072Pkcs1Sha256 @0 :Rsa3072Pkcs1Sha256;
        mldsa44 @1 :Mldsa44;
    }

    struct Rsa3072Pkcs1Sha256 {
        # An `rsa3072-pkcs1-sha256` verification key.

        pkcs1Der @0 :Data;
        # The ASN.1 DER encoding of an `RSAPublicKey`, as defined in
        # [Appendix A.1.1 of RFC 8017].
        #
        # [Appendix A.1.1 of RFC 8017]:
        # <https://www.rfc-editor.org/info/rfc8017/#appendix-A.1.1>
    }

    struct Mldsa44 {
        # An `mldsa44` verification key.

        bytes @0 :Data;
        # The public key *pk*, as defined in [Section 6.1 of FIPS 204].
        #
        # [Section 6.1 of FIPS 204]:
        # <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
    }
}

struct SigningKey {
    # A persisted signing key.

    union {
        software @0 :Software;
        remote @1 :Remote;
        yubikey @2 :Yubikey;
    }

    struct Software {
        # A software signing key.

        union {
            rsa3072Pkcs1Sha256 @0 :Rsa3072Pkcs1Sha256;
            mldsa44 @1 :Mldsa44;
        }

        struct Rsa3072Pkcs1Sha256 {
            # An `rsa3072-pkcs1-sha256` software signing key.

            pkcs1Der @0 :Data;
            # The ASN.1 DER encoding of an `RSAPrivateKey`, as defined
            # in [Appendix A.1.2 of RFC 8017].
            #
            # [Appendix A.1.2 of RFC 8017]:
            # <https://www.rfc-editor.org/info/rfc8017/#appendix-A.1.2>
        }

        struct Mldsa44 {
            # An `mldsa44` software signing key.

            seed @0 :Data;
            # The seed *𝜉*, as defined in [Section 6.1 of FIPS 204].
            #
            # [Section 6.1 of FIPS 204]:
            # <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=32&nameddest=subsection.6.1&:~:text=6.1,(Internal),-The>
        }
    }

    struct Remote {
        # A signing key accessed through a server.

        remoteRef @0 :Local.RemoteRef;
        # A persistent reference to the remote signing key.

        verificationKey @1 :VerificationKey;
        # The verification key corresponding to the remote signing key.
    }

    struct Yubikey {
        # A signing key accessed through a YubiKey‐compatible
        # PIV application.

        serial @0 :UInt32;
        # The serial number of the YubiKey.

        pin @2 :Data;
        # The PIN used to authenticate to the PIV application.

        slot @1 :UInt8;
        # The slot the signing key is stored in.

        verificationKey @3 :VerificationKey;
        # The verification key corresponding to the slot’s signing key.
    }
}

interface Restorer(Ref) {
    # Access to restore sturdy references in a given per‐realm format.

    restore @0 (sturdyRef :Ref) -> (cap :Capability);
    # Restores a sturdy reference to a capability.
}

interface Bootstrap(Ref) {
    # The bootstrap interface for a context.

    getRestorer @0 () -> (restorer :Restorer(Ref));
    # Returns a restorer for sturdy references.
}

interface UnixSocketServer extends(Bootstrap(FileRef)) {
    # A Unix socket server.

    interface FileRef {
        # A persistent reference to an object, identified by a POSIX
        # file identity and passed between vats as a file descriptor
        # with read access.
    }
}

interface Local extends(Bootstrap(RemoteRef)) {
    # A local context.

    struct RemoteRef {
        # A persistent reference to an object on a remote server.

        socketPath @0 :Text;
        # The path to the server’s Unix socket.

        fileRefPath @1 :Text;
        # The path to the file reference corresponding to the remote object.
    }

    struct File {
        # The top‐level structure of a persisted file.

        union {
            verificationKey @0 :VerificationKey;
            signingKey @1 :SigningKey;
        }
    }
}
