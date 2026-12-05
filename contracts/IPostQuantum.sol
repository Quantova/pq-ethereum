// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice ERC-8801. The scheme byte and the post quantum public key an account verifies against.
interface IPostQuantumAccount {
    function postQuantumCredential() external view returns (bytes1 scheme, bytes memory publicKey);
}

/// @notice ERC-8803. The scheme byte and the ML-KEM public key an account receives encrypted data under.
interface IPostQuantumEncryption {
    function encryptionCredential() external view returns (bytes1 scheme, bytes memory publicKey);
}

/// @notice ERC-8804. The cryptographic schemes a contract uses and whether they are all post quantum.
interface ICryptographicCapabilities {
    function cryptographicSchemes() external view returns (bytes memory schemes);
    function isPostQuantum() external view returns (bool);
}
