// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {PQVerifier} from "./PQVerifier.sol";
import {IPostQuantumAccount, IPostQuantumEncryption, ICryptographicCapabilities} from "./IPostQuantum.sol";

// Minimal ERC-4337 account interface.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

interface IAccount {
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}

contract PostQuantumAccount is
    IAccount,
    IPostQuantumAccount,
    IPostQuantumEncryption,
    ICryptographicCapabilities
{
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    bytes1 public signatureScheme;
    bytes public signaturePublicKey;
    bytes1 public kemScheme;
    bytes public kemPublicKey;

    constructor(bytes1 sigScheme, bytes memory sigKey, bytes1 encScheme, bytes memory encKey) {
        signatureScheme = sigScheme;
        signaturePublicKey = sigKey;
        kemScheme = encScheme;
        kemPublicKey = encKey;
    }

    function postQuantumCredential() external view returns (bytes1 scheme, bytes memory publicKey) {
        return (signatureScheme, signaturePublicKey);
    }

    function encryptionCredential() external view returns (bytes1 scheme, bytes memory publicKey) {
        return (kemScheme, kemPublicKey);
    }

    function cryptographicSchemes() external view returns (bytes memory schemes) {
        return abi.encodePacked(signatureScheme, kemScheme);
    }

    function isPostQuantum() external pure returns (bool) {
        return true;
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256)
        external
        view
        returns (uint256 validationData)
    {
        return _check(userOpHash, userOp.signature) ? 0 : SIG_VALIDATION_FAILED;
    }

    // ERC-8802 over ERC-1271. Verifies a post quantum signature on a 32 byte hash.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _check(hash, signature) ? ERC1271_MAGIC : bytes4(0xffffffff);
    }

    // Strip the leading scheme byte and verify the raw signature against the stored credential.
    function _check(bytes32 digest, bytes calldata encoded) internal view returns (bool) {
        if (encoded.length == 0) return false;
        bytes1 sigScheme = encoded[0];
        if (sigScheme != signatureScheme) return false;
        bytes memory raw = encoded[1:];
        return PQVerifier.verify(signatureScheme, signaturePublicKey, raw, digest);
    }
}
