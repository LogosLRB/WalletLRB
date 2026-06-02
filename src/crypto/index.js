// Single entry point for the wallet's cryptographic primitives.
//
// Import patterns:
//   import * as crypto from "./crypto/index.js"
//   import { ed25519, mlDsa } from "./crypto/index.js"
//   import { hash } from "./crypto/blake3.js"  // direct module import also fine

export * as constants from "./constants.js";

export * as ed25519 from "./ed25519.js";
export * as mlDsa from "./ml_dsa.js";
export * as x25519 from "./x25519.js";
export * as mlKem from "./ml_kem.js";
export * as blake3 from "./blake3.js";
export * as aesGcm from "./aes_gcm.js";
export * as argon2 from "./argon2.js";
