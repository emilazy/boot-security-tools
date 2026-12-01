<!--
SPDX-FileCopyrightText: 2026 Emily <hello@emily.moe>

SPDX-License-Identifier: BlueOak-1.0.0
-->

# kmodigest

A tool to produce deterministic Linux kernel module signatures and certificates.

## Background

The Secure Boot shim review board
[requires Linux Kernel Lockdown to be enforced]. [Kernel Lockdown] aims to
protect the kernel image and its execution environment, even from the `root`
user. As a result, it enforces that loaded kernel modules carry valid signatures
from a trusted key. This [poses a problem for reproducible builds]: by default,
the kernel build system will generate an ephemeral signing key, enrol its
corresponding verification key in the compiled‐in trusted keyring, and use it to
sign in‐tree modules before discarding it. This means that both the module
signatures and the kernel image itself are different on each build, jeopardizing
reproducibility.

[requires Linux Kernel Lockdown to be enforced]:
<https://github.com/rhboot/shim-review/blob/c4fead3234ef297e4e7b329c52e52a5348edf57b/README.md#how-does-your-signed-kernel-enforce-lockdown-when-your-system-runs-with-secure-boot-enabled>

[Kernel Lockdown]:
<https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html>

[poses a problem for reproducible builds]:
<https://docs.kernel.org/kbuild/reproducible-builds.html#module-signing>

The standard fix is to embed a long‐term module signing key in the kernel image
instead. However, this requires signing thousands of modules for each kernel
build, accepting the reduced security of a long‐term key and its attendant
ceremony of rotation and oversight, and taking on the obligation to ensure
through other means that
[modules from one kernel build cannot be loaded into another]. It also means
that kernel images, kernel modules, and everything downstream of them like
initramfs contents cannot be bit‐for‐bit reproduced independently without the
corresponding signatures being available.

[modules from one kernel build cannot be loaded into another]:
<https://github.com/rhboot/shim-review/blob/c4fead3234ef297e4e7b329c52e52a5348edf57b/README.md#do-you-use-an-ephemeral-key-for-signing-kernel-modules>

A signature on the top‐level kernel image is inherently required when using
Secure Boot, and [autopen] is designed to make this possible with the minimum
sacrifice of the properties that make Nix a strong tool for verifiable
reproducible builds. However, the more signatures that are involved and the
deeper in the build graph they’re required, the more inconvenient independent
builds and reproducibility checking become. We would like as much of the package
graph as possible to be buildable without involving autopen or blocking on Hydra
builds, and for only the smallest and shallowest possible subset of it to change
when using a different key. Users who don’t need in‐band signatures – say, who
use Measured Boot with a pinned digest of a kernel build – should ideally be
able to do without them entirely and not have to trust any key at all.

[autopen]: <../autopen>

Thomas Weißschuh’s work on upstream support for
[hash‐based module integrity checking] will resolve this by allowing a fixed set
of module hash digests to be built into the kernel rather than a verification
key; in the [latest version], this takes the form of a single Merkle tree root
hash. However, that work has not yet landed upstream as of Linux 7.2, so
distributions like Nixpkgs that avoid carrying kernel patches cannot make use of
it yet.

[hash‐based module integrity checking]: <https://lwn.net/Articles/1012946/>

[latest version]:
<https://lore.kernel.org/all/20260505-module-hashes-v5-0-e174a5a49fce@weissschuh.net/>

## Design

kmodigest solves this issue by allowing modules to be enrolled by digest in the
kernel’s built‐in roots of trust today, without any changes to the kernel. It
produces a result equivalent in functionality and security to signing each
module with its own ephemeral ECDSA key, except that the verification key and
signature can be derived deterministically from the module contents without any
private key material.

This is accomplished with ECDSA public key recovery: given a message and a
signature, we can deterministically derive a verification key under which that
signature validates that message. The original use case for this operation was
to avoid having to transmit the verification key corresponding to a signature
produced through the normal method using a private signing key.

We can also use it for deterministic signing, however: by using
[nothing‐up‐my‐sleeve] signature values and deriving a verification key for each
message, we can essentially turn ECDSA into a cryptographic hash function, with
each verification key committing to the digest of a single specific message.
Enrolling a set of these verification keys as trusted issuers for signature
verification is then functionally equivalent to enrolling a set of content
digests.

[nothing‐up‐my‐sleeve]:
<https://en.wikipedia.org/wiki/Nothing-up-my-sleeve_number>

kmodigest achieves this by deriving signature values from module contents using
[RFC 9380]’s procedures for hashing to elliptic curves. Public key recovery
gives us a verification key under which the computed signature verifies the
module contents. The process is equivalent to generating a signing key, signing
a single message with a random nonce, and then throwing the key material away,
except the result is deterministic and publicly auditable. Nobody knows the
corresponding signing key, as finding it would require breaking the elliptic
curve discrete logarithm problem, and forging a signature that validates a
different message under the same key would amount to breaking the signature
scheme’s resistance to existential forgery. (Note that other signing schemes
such as Ed25519 and ML‐DSA commit to the verification key as part of signature
generation, which means [you can’t do public key recovery] for them. Hopefully,
though, hash‐based integrity checking will land in the kernel before quantum
computers break ECDSA!)

[RFC 9380]: <https://www.rfc-editor.org/info/rfc9380/>

[you can’t do public key recovery]:
<https://keymaterial.net/2024/06/15/reconstructing-public-keys-from-signatures/>

For each module, we deterministically derive the corresponding ECDSA secp256r1
verification key and signature, assemble an X.509 certificate containing it to
include in the kernel’s built‐in system keyring, and attach the signature and
certificate identifier to the module. This gives us fully deterministic kernel
images that anyone can reproduce and that can load a predefined set of modules
when lockdown is enabled, at the cost of 260 uncompressed bytes of certificate
per module (~0.4× after Zstandard compression). Once the hash‐based module
integrity checking work lands upstream, those certificates can be replaced by a
single Merkle tree root hash without changing the fundamental model.

For practical prior art of similar keyless recovery schemes, see
[“Secure signatures without a private key”] by Paul Meyer and Leonard Cohnen,
and the Ethereum Improvement Proposal [ERC‐2470].
[Section 3.2.4 of SEC 1, Version 2.0] discusses a similar but distinct use of
public key recovery on a signature not produced by a previous signing operation.

[“Secure signatures without a private key”]:
<https://katexochen.aro.bz/posts/reproducible-secure-signatures/>

[ERC‐2470]: <https://eips.ethereum.org/EIPS/eip-2470>

[Section 3.2.4 of SEC 1, Version 2.0]:
<https://www.secg.org/sec1-v2.pdf#page=32&nameddest=subsubsection.3.2.4&:~:text=3.2.4,Validation,-In>

## Building

Building kmodigest requires Rust 1.96 or later. This repository includes a Nix
flake with a `kmodigest` package.

## Usage

The following command will replace `example.ko` with a signed version, and write
the corresponding DER‐encoded X.509 certificate to `example.ko.cer`:

```console
$ kmodigest example.ko
```

Note that modules must be signed prior to compression. It is expected that
distributors will use kmodigest to replace the kernel build system’s standard
`scripts/sign-file` step, e.g. by enabling `MODULE_SIG_ALL`, setting
`MODULE_SIG_KEY` to the empty string, and overriding `cmd_sign='kmodigest $@'`
on the Make command line.

Since the kernel generally must be built before its modules, the simplest way to
enrol the certificates into the built‐in system keyring is to enable the
`SYSTEM_EXTRA_CERTIFICATE` kernel configuration option to reserve sufficient
space, use `scripts/insert-sys-cert` to patch them into `vmlinux` after modules
are built, and then build the final kernel image (`bzImage`, `vmlinuz.efi`, …).
This can also be used to insert certificates corresponding to out‐of‐tree
modules after the initial kernel build.

## Security

Given a subgroup ⟨*G*⟩ of an elliptic curve over a prime field
**F**<sub>*p*</sub> with generator point *G*, identity point *O*, and prime
order *n*, a verification key *Q* ∈ ⟨*G*⟩ ∖ {*O*}, a nonce point *R* =
(*x*<sub>*R*</sub>, *y*<sub>*R*</sub>) ∈ ⟨*G*⟩ ∖ {*O*}, the nonce commitment
*r* = *x*<sub>*R*</sub> mod *n* ∈ **F**<sub>*n*</sub> ∖ {0}, a scalar message
digest *e* ∈ **F**<sub>*n*</sub>, and a signature scalar *s* ∈
**F**<sub>*n*</sub> ∖ {0}, the ECDSA signature equation is *s*⋅*R* = *e*⋅*G* +
*r*⋅*Q*.

The fundamental ECDSA operations all derive from this. Verification fixes *Q*,
*e*, *R*, *s* and checks the equation. Signing fixes a signing key *d*, nonce
*k*, and *e*, sets *Q* = *d*⋅*G* and *R* = *k*⋅*G*, and solves for *s* =
*k*<sup>−1</sup>⋅(*e* + *r*⋅*d*). Public key recovery fixes *e*, *R*, and *s*,
and solves for *Q* = *r*<sup>−1</sup>⋅(*s*⋅*R* − *e*⋅*G*).

Conventionally, we derive *e* = H(*m*) from a fixed hash‐to‐scalar function H ∈
{0,1}\* → **F**<sub>*n*</sub> and message *m* ∈ {0,1}\*, and transmit signatures
as (*r*, *s*), from which we can recover a candidate nonce point *R* =
*s*<sup>−1</sup>⋅(*e*⋅*G* + *r*⋅*Q*). Verification of the full equation is then
equivalent to checking that *r* = *x*<sub>*R*</sub> mod *n*. Public key recovery
requires an additional recovery identifier *v* to disambiguate among the few
potential candidate nonce points.

Our single‐message verification key scheme fixes a hash‐to‐curve function
H<sub>*R*</sub> ∈ {0,1}\* → ⟨*G*⟩ and hash‐to‐scalar function H<sub>*s*</sub> ∈
{0,1}\* → **F**<sub>*n*</sub>, takes a message *m* as input, sets *R* =
H<sub>*R*</sub>(*m*) and *s* = H<sub>*s*</sub>(*m*), and solves for *Q* with
public key recovery. This is equivalent to conventional signing of *m* with the
nonce *k* = dlog<sub>*G*</sub>(H<sub>*R*</sub>(*m*)) and the signing key *d* =
*r*<sup>−1</sup>⋅(H<sub>*s*</sub>(*m*)⋅*k* − H(*m*)). Since nobody can
efficiently compute dlog<sub>*G*</sub>(H<sub>*R*</sub>(*m*)) without breaking
the elliptic curve discrete logarithm problem as long as H<sub>*R*</sub> behaves
like a random oracle, the nonce and signing key cannot be recovered.

By modelling H<sub>*R*</sub> and H<sub>*s*</sub> as independent programmable
random oracles, we can reduce the security of a single‐message key against
existential forgery to the security of ECDSA against existential forgery under
single‐known‐message attack. Given a forger against the single‐message key for
*m*, we construct an EUF‐1KMA adversary as follows: we are given a verification
key *Q*, a signature (*r*, *s*) for *m* under *Q*, and need to output a forgery
(*m*′, *r*′, *s*′) such that *m*′ ≠ *m* and (*r*′, *s*′) is a valid signature
for *m*′ under *Q*. We recover the nonce point *R* and program
H<sub>*R*</sub>(*m*) ← *R* and H<sub>*s*</sub>(*m*) ← *s*, so that the
single‐message verification key for *m* is precisely *Q*. Then we run the forger
with random outputs for all other inputs of H<sub>*R*</sub> and H<sub>*s*</sub>,
and output whatever forgery it produces.

Since security against EUF‐1KMA is implied by security against the standard
EUF‐CMA (existential forgery under chosen‐message attack), this tight reduction
establishes the security of our scheme given the standard security notion of
ECDSA. The proof relies on our hash functions having uniformly distributed
outputs. With ideal hash functions, this results in a distribution of
verification keys and signatures indistinguishable from standard ECDSA key
generation and signing, modulo the latter’s astronomically low nonce rejection
probability of around *n*<sup>−1</sup>. In practice, this holds up to the
security of the RFC 9380 construction and its 2<sup>−128</sup> upper bound on
per‐hash bias for 256‐bit curves.

Disclaimer: I am not a cryptographer. The reduction here is pretty trivial and
the general keyless recovery trick is well‐established, but I offer no warranty
for these claims.

## Funding

This project is funded through
[NGI Fediversity Fund](https://nlnet.nl/fediversity/), a fund established by
[NLnet](https://nlnet.nl/) with financial support from the European Commission’s
[Next Generation Internet](https://ngi.eu/) programme. Learn more at the
[NLnet project page](https://nlnet.nl/project/NixOS-verifiedboot/).

## Licence

kmodigest is available under the
[Blue Oak Model License 1.0.0](../LICENSES/BlueOak-1.0.0.txt). The repository is
compliant with the [REUSE](https://reuse.software/) specification.
