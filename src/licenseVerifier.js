'use strict';

const crypto = require('node:crypto');

// Production Ed25519 public key shared by Creem LIVE SKUs VB1 ($49) and BP1 ($149)
const UNIFIED_ED25519_PUBKEY_HEX = '39b350c83389ab8cc9a63f7b0ee3d6b4aa567987db1246ed3f3309d5846fa27e';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ACCEPTED_FAMILIES = new Set(['VB1', 'BP1']);

const SKU_METADATA = {
  VB1: { productId: 'prod_4jslo9QjLAJehF1jED0zLv', label: 'VibeShip Guard Local Pro ($49)' },
  BP1: { productId: 'prod_4IW32tBICwiOF5P6j1QdEG', label: 'TryOurAITools All-Access B2B Suite Pass ($149)' },
};

function base64UrlToBuffer(input) {
  const norm = String(input || '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = norm.length % 4 === 0 ? 0 : 4 - (norm.length % 4);
  return Buffer.from(norm + '='.repeat(padLen), 'base64');
}

function buildEd25519PublicKey(hexKey) {
  const rawPub = Buffer.from(String(hexKey || '').trim(), 'hex');
  if (rawPub.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes (64 hex chars).');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
    format: 'der',
    type: 'spki',
  });
}

function verifyOfflineLicenseKey(rawKey, { publicKeyHex = UNIFIED_ED25519_PUBKEY_HEX, todayIso = new Date().toISOString().slice(0, 10) } = {}) {
  const trimmed = String(rawKey || '').trim();
  if (!trimmed) {
    return { valid: false, tier: 'FREE', family: null, reason: 'No license key supplied.' };
  }

  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    return { valid: false, tier: 'FREE', family: null, reason: 'Invalid format (expected VB1.xxx.xxx or BP1.xxx.xxx).' };
  }

  const [family, payloadB64, sigB64] = parts;
  if (!ACCEPTED_FAMILIES.has(family)) {
    return { valid: false, tier: 'FREE', family, reason: `Unsupported license family "${family}" (expected VB1 or BP1).` };
  }

  try {
    const pubKey = buildEd25519PublicKey(publicKeyHex);
    const msg = Buffer.from(`${family}.${payloadB64}`, 'utf8');
    const sig = base64UrlToBuffer(sigB64);
    const sigValid = crypto.verify(null, msg, pubKey, sig);
    if (!sigValid) {
      return { valid: false, tier: 'FREE', family, reason: 'Ed25519 signature verification failed.' };
    }

    const payload = JSON.parse(base64UrlToBuffer(payloadB64).toString('utf8'));
    const exp = payload.exp ? String(payload.exp) : 'PERP';
    if (exp !== 'PERP' && exp !== 'lifetime' && exp < todayIso) {
      return { valid: false, tier: 'FREE', family, expiresAt: exp, reason: `License expired on ${exp}.` };
    }

    return {
      valid: true,
      tier: 'PRO',
      family,
      productId: SKU_METADATA[family].productId,
      productLabel: SKU_METADATA[family].label,
      holder: payload.holder || 'Verified Pro Holder',
      licenseId: payload.id || '-',
      expiresAt: exp,
      reason: 'Verified offline via Ed25519.',
    };
  } catch (err) {
    return { valid: false, tier: 'FREE', family, reason: err instanceof Error ? err.message : 'Malformed license key.' };
  }
}

module.exports = {
  UNIFIED_ED25519_PUBKEY_HEX,
  ACCEPTED_FAMILIES,
  SKU_METADATA,
  verifyOfflineLicenseKey,
};
