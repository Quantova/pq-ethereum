// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title Post quantum signature verifier
/// @notice Dispatches a signature verification to the precompile registered for
/// a scheme byte and returns whether the signature is valid. The precompiles are
/// defined by EIP-8355 for ML-DSA and by EIP-8800 for SLH-DSA. Their addresses
/// are placeholders until those EIPs are scheduled, and a reader MUST confirm the
/// final addresses before deployment.
library PQVerifier {
    // ML-DSA precompiles, EIP-8355.
    address internal constant MLDSA44 = address(0x12);
    address internal constant MLDSA65 = address(0x13);
    address internal constant MLDSA87 = address(0x14);
    // SLH-DSA precompiles, EIP-8800.
    address internal constant SLHDSA_128S = address(0x15);
    address internal constant SLHDSA_192S = address(0x16);
    address internal constant SLHDSA_256S = address(0x17);

    /// @notice The precompile address and the fixed signature size for a scheme byte.
    function params(bytes1 scheme) internal pure returns (address precompile, uint256 sigSize) {
        if (scheme == 0x01) return (MLDSA44, 2420);
        if (scheme == 0x02) return (MLDSA65, 3309);
        if (scheme == 0x03) return (MLDSA87, 4627);
        if (scheme == 0x11) return (SLHDSA_128S, 7856);
        if (scheme == 0x12) return (SLHDSA_192S, 16224);
        if (scheme == 0x13) return (SLHDSA_256S, 29792);
        return (address(0), 0);
    }

    /// @notice Verifies a post quantum signature over a 32 byte digest.
    /// @param scheme The scheme byte of the account credential.
    /// @param publicKey The account public key, at the fixed size for the scheme.
    /// @param signature The raw signature, at the fixed size for the scheme, without the scheme byte.
    /// @param digest The 32 byte message the signature covers.
    /// @return valid True when the precompile returns one.
    function verify(bytes1 scheme, bytes memory publicKey, bytes memory signature, bytes32 digest)
        internal
        view
        returns (bool valid)
    {
        (address precompile, uint256 sigSize) = params(scheme);
        if (precompile == address(0) || signature.length != sigSize) return false;
        bytes memory input = abi.encodePacked(publicKey, signature, digest);
        (bool ok, bytes memory out) = precompile.staticcall(input);
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}
