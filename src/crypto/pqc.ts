/**
 * MASB Post-Quantum Cryptography Module — NSA CNSA 2.0 Suite
 *
 * Implements the NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0):
 *  - Symmetric Encryption: AES-256-GCM (WebCrypto)
 *  - Hashing & MACs:       SHA-384 & HMAC-SHA-384 (WebCrypto)
 *  - Key Encapsulation:    ML-KEM-1024 (NIST FIPS 203 via @noble/post-quantum)
 *  - Digital Signatures:   ML-DSA-87   (NIST FIPS 204 via @noble/post-quantum)
 *
 * 100% pure TypeScript + WebCrypto: runs identically on Cloudflare Workers,
 * Vercel Edge, Docker, and Node.js 22+ with zero native C++ bindings.
 */
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const te = new TextEncoder();
const td = new TextDecoder();

export const CNSA_2_0_PROFILE = {
  suite: 'NSA-CNSA-2.0',
  kem: 'ML-KEM-1024 (FIPS 203)',
  signature: 'ML-DSA-87 (FIPS 204)',
  symmetric: 'AES-256-GCM',
  hash: 'SHA-384',
  mac: 'HMAC-SHA-384',
  edgeTlsNote: 'Cloudflare/Vercel edge TLS negotiates X25519MLKEM768 hybrid key exchange automatically.',
} as const;

export interface PqcSealedEnvelope {
  suite: 'NSA-CNSA-2.0';
  alg: 'ML-KEM-1024+AES-256-GCM';
  kemCiphertext: string;
  iv: string;
  ciphertext: string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** CNSA 2.0 SHA-384 digest (hex) */
export async function sha384Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-384', te.encode(input));
  return bytesToHex(new Uint8Array(buf));
}

/** CNSA 2.0 HMAC-SHA-384 (hex) */
export async function hmacSha384Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    te.encode(secret),
    { name: 'HMAC', hash: 'SHA-384' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, te.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

/** Generate NIST FIPS 204 ML-DSA-87 signing keypair (CNSA 2.0) */
export function pqcGenerateMlDsa87Keypair(): { publicKey: string; secretKey: string } {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  return { publicKey: bytesToBase64(publicKey), secretKey: bytesToBase64(secretKey) };
}

/** Sign UTF-8 message using NIST FIPS 204 ML-DSA-87 */
export function pqcSignMlDsa87(message: string, secretKeyB64: string): string {
  const sig = ml_dsa87.sign(te.encode(message), base64ToBytes(secretKeyB64));
  return bytesToBase64(sig);
}

/** Verify UTF-8 message using NIST FIPS 204 ML-DSA-87 (fail-closed) */
export function pqcVerifyMlDsa87(message: string, signatureB64: string, publicKeyB64: string): boolean {
  try {
    return ml_dsa87.verify(base64ToBytes(signatureB64), te.encode(message), base64ToBytes(publicKeyB64));
  } catch {
    return false;
  }
}

/** Generate NIST FIPS 203 ML-KEM-1024 key encapsulation keypair (CNSA 2.0) */
export function pqcGenerateMlKem1024Keypair(): { publicKey: string; secretKey: string } {
  const seed = new Uint8Array(64);
  crypto.getRandomValues(seed);
  const { publicKey, secretKey } = ml_kem1024.keygen(seed);
  return { publicKey: bytesToBase64(publicKey), secretKey: bytesToBase64(secretKey) };
}

async function deriveAes256KeyFromSharedSecret(sharedSecret: Uint8Array): Promise<CryptoKey> {
  // Derive 256-bit AES key from ML-KEM-1024 shared secret via HKDF-SHA-384 (CNSA 2.0)
  const hkdfKey = await crypto.subtle.importKey('raw', sharedSecret as BufferSource, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-384',
      salt: te.encode('MASB-CNSA-2.0-ML-KEM-1024'),
      info: te.encode('MASB-AES-256-GCM-ENVELOPE'),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Seal plaintext into an NSA CNSA 2.0 ML-KEM-1024 + AES-256-GCM envelope */
export async function pqcSealEnvelope(plaintext: string, recipientPublicKeyB64: string): Promise<PqcSealedEnvelope> {
  const { cipherText: kemCt, sharedSecret } = ml_kem1024.encapsulate(base64ToBytes(recipientPublicKeyB64));
  const aesKey = await deriveAes256KeyFromSharedSecret(sharedSecret);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = te.encode('NSA-CNSA-2.0:ML-KEM-1024+AES-256-GCM');
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad }, aesKey, te.encode(plaintext));
  return {
    suite: 'NSA-CNSA-2.0',
    alg: 'ML-KEM-1024+AES-256-GCM',
    kemCiphertext: bytesToBase64(kemCt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ct)),
  };
}

/** Open an NSA CNSA 2.0 ML-KEM-1024 + AES-256-GCM envelope */
export async function pqcOpenEnvelope(envelope: PqcSealedEnvelope, recipientSecretKeyB64: string): Promise<string> {
  if (envelope.suite !== 'NSA-CNSA-2.0' || envelope.alg !== 'ML-KEM-1024+AES-256-GCM') {
    throw new Error('Unsupported PQC envelope suite/algorithm.');
  }
  const sharedSecret = ml_kem1024.decapsulate(base64ToBytes(envelope.kemCiphertext), base64ToBytes(recipientSecretKeyB64));
  const aesKey = await deriveAes256KeyFromSharedSecret(sharedSecret);
  const aad = te.encode('NSA-CNSA-2.0:ML-KEM-1024+AES-256-GCM');
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(envelope.iv) as BufferSource, additionalData: aad },
    aesKey,
    base64ToBytes(envelope.ciphertext) as BufferSource,
  );
  return td.decode(pt);
}
