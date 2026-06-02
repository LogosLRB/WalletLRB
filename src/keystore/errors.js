// Typed errors for the keystore. The wallet UI distinguishes "wrong
// password" from "no keystore exists" from "keystore is locked"; using
// instanceof checks against these classes is cleaner than string-matching
// generic Error messages.

export class KeystoreError extends Error {
    constructor(message, kind, cause) {
        super(message);
        this.name = "KeystoreError";
        this.kind = kind;
        if (cause !== undefined) this.cause = cause;
    }
}

export class KeystoreNotInitializedError extends KeystoreError {
    constructor() {
        super("no keystore record found", "not_initialized");
        this.name = "KeystoreNotInitializedError";
    }
}

export class KeystoreAlreadyExistsError extends KeystoreError {
    constructor() {
        super("a keystore record already exists", "already_exists");
        this.name = "KeystoreAlreadyExistsError";
    }
}

export class KeystoreLockedError extends KeystoreError {
    constructor() {
        super("session is locked — secret material has been zeroed", "locked");
        this.name = "KeystoreLockedError";
    }
}

/** Wrong password OR tampered ciphertext — indistinguishable by design. */
export class KeystoreWrongPasswordError extends KeystoreError {
    constructor(cause) {
        super("wrong password or corrupted keystore", "wrong_password", cause);
        this.name = "KeystoreWrongPasswordError";
    }
}

export class KeystoreCorruptError extends KeystoreError {
    constructor(detail, cause) {
        super(`keystore record is corrupt: ${detail}`, "corrupt", cause);
        this.name = "KeystoreCorruptError";
    }
}

export class KeystoreUnsupportedVersionError extends KeystoreError {
    constructor(version) {
        super(`unsupported keystore format version: ${version}`, "unsupported_version");
        this.name = "KeystoreUnsupportedVersionError";
        this.version = version;
    }
}
