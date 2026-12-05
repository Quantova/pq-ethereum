// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

// Dispatches a scheme byte to its verification precompile.
// Addresses are placeholders until EIP-8355 (ML-DSA) and EIP-8800 (SLH-DSA) are scheduled; confirm before deployment.
library PQVerifier {
    address internal constant MLDSA44 = address(0x12);
    address internal constant MLDSA65 = address(0x13);
    address internal constant MLDSA87 = address(0x14);
    address internal constant SLHDSA_128S = address(0x15);
    address internal constant SLHDSA_192S = address(0x16);
    address internal constant SLHDSA_256S = address(0x17);

    // Precompile address and fixed signature size per scheme byte.
    function params(bytes1 scheme) internal pure returns (address precompile, uint256 sigSize) {
        if (scheme == 0x01) return (MLDSA44, 2420);
        if (scheme == 0x02) return (MLDSA65, 3309);
        if (scheme == 0x03) return (MLDSA87, 4627);
        if (scheme == 0x11) return (SLHDSA_128S, 7856);
        if (scheme == 0x12) return (SLHDSA_192S, 16224);
        if (scheme == 0x13) return (SLHDSA_256S, 29792);
        return (address(0), 0);
    }

    function verify(bytes1 scheme, bytes memory publicKey, bytes memory signature, bytes32 digest)
        internal
        view
        returns (bool valid)
    {
        (address precompile, uint256 sigSize) = params(scheme);
        // Unknown scheme or wrong signature length fails closed.
        if (precompile == address(0) || signature.length != sigSize) return false;
        bytes memory input = abi.encodePacked(publicKey, signature, digest);
        (bool ok, bytes memory out) = precompile.staticcall(input);
        return ok && out.length == 32 && uint256(bytes32(out)) == 1;
    }
}
