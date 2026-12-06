
const RAXNET_CRYPTO = (() => {
  const encoder = new TextEncoder();

  // Generate a cryptographically secure random key
  async function generateKey() {
    return crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256
      },
      true,
      ["encrypt", "decrypt"]
    );
  }

  // Encrypt a file using a fresh random 96-bit nonce
  async function encryptFile(file, key) {
    const nonce = crypto.getRandomValues(
      new Uint8Array(12)
    );

    const data = await file.arrayBuffer();

    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce
      },
      key,
      data
    );

    return {
      encrypted,
      nonce
    };
  }

  // Decrypt an encrypted file
  async function decryptFile(encrypted, nonce, key) {
    return crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce
      },
      key,
      encrypted
    );
  }

  return Object.freeze({
    generateKey,
    encryptFile,
    decryptFile
  });
})();
