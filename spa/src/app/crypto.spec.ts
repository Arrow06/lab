import {
  aesDecrypt,
  aesEncrypt,
  fromBase64,
  generateAesKey,
  importAesKey,
  randomSessionId,
  rsaEncrypt,
  sha256Hex,
  toBase64,
} from './crypto';
import { serverFixtures as fx } from './testing/server-fixtures';

async function rsaDecryptWithServerPrivateKey(cipherBase64: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'pkcs8',
    fromBase64(fx.rsaPrivateKey),
    { name: 'RSA-OAEP', hash: 'SHA-256' },
    false,
    ['decrypt'],
  );
  const plain = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, key, fromBase64(cipherBase64));
  return new TextDecoder().decode(plain);
}

describe('crypto compatibility with the Python server', () => {
  it('decrypts RSA-OAEP cipher text produced by the server RsaService', async () => {
    expect(await rsaDecryptWithServerPrivateKey(fx.rsaCipherFromServer)).toBe(fx.plainText);
  });

  it('encrypts with the server public key so the server private key can decrypt', async () => {
    const cipher = await rsaEncrypt(fx.rsaPublicKey, fx.plainText);
    expect(fromBase64(cipher).length).toBe(256);
    expect(await rsaDecryptWithServerPrivateKey(cipher)).toBe(fx.plainText);
  });

  it('decrypts AES-256-CBC cipher text produced by the server AesService', async () => {
    const aes = await importAesKey(fx.aesKey, fx.aesIv);
    expect(await aesDecrypt(aes, fx.aesCipherFromServer)).toBe(fx.plainText);
  });

  it('produces exactly the same AES cipher text as the server for the same key and IV', async () => {
    const aes = await importAesKey(fx.aesKey, fx.aesIv);
    expect(await aesEncrypt(aes, fx.plainText)).toBe(fx.aesCipherFromServer);
  });

  it('computes the same SHA-256 hex digest as the server HashService', async () => {
    expect(await sha256Hex(fx.plainText)).toBe(fx.sha256);
    expect(await sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});

describe('browser crypto helpers', () => {
  it('generates a 256-bit AES key and a 128-bit IV in base64', async () => {
    const aes = await generateAesKey();
    expect(fromBase64(aes.keyBase64).length).toBe(32);
    expect(fromBase64(aes.ivBase64).length).toBe(16);
  });

  it('round-trips text through AES with a generated key', async () => {
    const aes = await generateAesKey();
    const cipher = await aesEncrypt(aes, 'Тестове повідомлення');
    expect(await aesDecrypt(aes, cipher)).toBe('Тестове повідомлення');
  });

  it('fails to decrypt with another key', async () => {
    const cipher = await aesEncrypt(await generateAesKey(), 'secret message for one key only');
    await expect(aesDecrypt(await generateAesKey(), cipher)).rejects.toBeTruthy();
  });

  it('converts base64 both ways', () => {
    const bytes = Uint8Array.from([0, 1, 127, 128, 255]);
    expect(fromBase64(toBase64(bytes))).toEqual(bytes);
  });

  it('creates six-digit session numbers', () => {
    for (let i = 0; i < 100; i++) {
      const id = randomSessionId();
      expect(id).toBeGreaterThanOrEqual(100_000);
      expect(id).toBeLessThan(1_000_000);
    }
  });
});
