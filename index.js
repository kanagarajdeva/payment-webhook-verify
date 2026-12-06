const crypto = require('crypto');

/**
 * Verify webhook signature (generic HMAC version).
 * @param {string|Buffer} rawBody - Raw request body, must NOT be parsed JSON.
 * @param {string} signature - Signature value from the request header.
 * @param {string} secret - Shared secret key.
 * @param {object} [options]
 * @param {string} [options.encoding='hex'] - 'hex' or 'base64'
 * @param {string} [options.algorithm='sha256']
 * @returns {boolean}
 */
function verifySignature(rawBody, signature, secret, options = {}) {
  const { encoding = 'hex', algorithm = 'sha256' } = options;

  if (!rawBody || !signature || !secret) {
    throw new Error('Missing required parameters: rawBody, signature, secret');
  }

  const bodyBuffer = Buffer.isBuffer(rawBody)
    ? rawBody
    : Buffer.from(rawBody, 'utf8');

  const expected = crypto
    .createHmac(algorithm, secret)
    .update(bodyBuffer)
    .digest(encoding);

  try {
    return crypto.timingSafeEqual(
      Buffer.from(expected, encoding),
      Buffer.from(signature, encoding)
    );
  } catch {
    return false;
  }
}

/**
 * Verify Stripe-style signature header: "t=timestamp,v1=signature".
 * Signed payload is `${timestamp}.${rawBody}`.
 */
function verifyStripeStyle(rawBody, signatureHeader, secret, toleranceSeconds = 300) {
  if (!signatureHeader) return false;

  const parts = signatureHeader.split(',');
  let timestamp = null;
  let signature = null;

  for (const part of parts) {
    const [key, value] = part.split('=');
    if (key === 't') timestamp = value;
    if (key === 'v1') signature = value;
  }

  if (!timestamp || !signature) return false;

  const now = Math.floor(Date.now() / 1000);
  const ts = parseInt(timestamp, 10);
  if (Number.isNaN(ts) || Math.abs(now - ts) > toleranceSeconds) {
    return false;
  }

  const signedPayload = `${timestamp}.${rawBody}`;
  return verifySignature(signedPayload, signature, secret, { encoding: 'hex' });
}

module.exports = { verifySignature, verifyStripeStyle };
