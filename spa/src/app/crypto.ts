const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export interface AesKeyMaterial {
  key: CryptoKey;
  iv: Uint8Array<ArrayBuffer>;
  keyBase64: string;
  ivBase64: string;
}

export function toBase64(data: ArrayBuffer | Uint8Array<ArrayBuffer>): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

export async function rsaEncrypt(publicKeyBase64: string, plainText: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'spki',
    fromBase64(publicKeyBase64),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['encrypt'],
  );
  const cipher = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, encoder.encode(plainText));
  return toBase64(cipher);
}

export async function generateAesKey(): Promise<AesKeyMaterial> {
  const key = await crypto.subtle.generateKey({ name: 'AES-CBC', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(16));
  return {
    key,
    iv,
    keyBase64: toBase64(await crypto.subtle.exportKey('raw', key)),
    ivBase64: toBase64(iv),
  };
}

export async function importAesKey(keyBase64: string, ivBase64: string): Promise<AesKeyMaterial> {
  const key = await crypto.subtle.importKey('raw', fromBase64(keyBase64), 'AES-CBC', true, [
    'encrypt',
    'decrypt',
  ]);
  return { key, iv: fromBase64(ivBase64), keyBase64, ivBase64 };
}

export async function aesEncrypt(aes: AesKeyMaterial, plainText: string): Promise<string> {
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-CBC', iv: aes.iv },
    aes.key,
    encoder.encode(plainText),
  );
  return toBase64(cipher);
}

export async function aesDecrypt(aes: AesKeyMaterial, cipherBase64: string): Promise<string> {
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-CBC', iv: aes.iv },
    aes.key,
    fromBase64(cipherBase64),
  );
  return decoder.decode(plain);
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function randomSessionId(): number {
  const [value] = crypto.getRandomValues(new Uint32Array(1));
  return 100_000 + (value % 900_000);
}
