
const RAXNET_CRYPTO = (() => {
  "use strict";

  const ITERATIONS = 600000;
  const encoder = new TextEncoder();

  function generateSalt() {
    return crypto.getRandomValues(new Uint8Array(16));
  }

  async function deriveVaultKey(accessCode, words, salt) {
    if (!crypto.subtle) {
      throw new Error("Secure Web Crypto is unavailable.");
    }

    if (!/^[A-Z0-9]{12}$/.test(accessCode)) {
      throw new Error("Invalid access code.");
    }

    if (!Array.isArray(words) || words.length !== 3) {
      throw new Error("Exactly three recovery words are required.");
    }

    if (!(salt instanceof Uint8Array) || salt.length !== 16) {
      throw new Error("Invalid vault salt.");
    }

    const normalizedWords = words.map(word =>
      word.normalize("NFKC").trim().toLowerCase()
    );

    if (normalizedWords.some(word => !word)) {
      throw new Error("Recovery words cannot be empty.");
    }

    const secret =
      accessCode + "|" + normalizedWords.join("|");

    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: ITERATIONS,
        hash: "SHA-256"
      },
      material,
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptFile(file, key) {
    const nonce = crypto.getRandomValues(
      new Uint8Array(12)
    );

    const data = await file.arrayBuffer();

    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce },
      key,
      data
    );

    return { ciphertext, nonce };
  }

  async function decryptFile(ciphertext, nonce, key) {
    if (!(nonce instanceof Uint8Array) || nonce.length !== 12) {
      throw new Error("Invalid encryption nonce.");
    }

    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce },
      key,
      ciphertext
    );
  }

  return Object.freeze({
    generateSalt,
    deriveVaultKey,
    encryptFile,
    decryptFile
  });
})();
