// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

// ERC-8801 signing credential.
interface IPostQuantumAccount {
    function postQuantumCredential() external view returns (bytes1 scheme, bytes memory publicKey);
}

// ERC-8803 ML-KEM encryption credential.
interface IPostQuantumEncryption {
    function encryptionCredential() external view returns (bytes1 scheme, bytes memory publicKey);
}

// ERC-8804 capability declaration.
interface ICryptographicCapabilities {
    function cryptographicSchemes() external view returns (bytes memory schemes);
    function isPostQuantum() external view returns (bool);
}
