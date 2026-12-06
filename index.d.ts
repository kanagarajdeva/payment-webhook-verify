export function verifySignature(
  rawBody: string | Buffer,
  signature: string,
  secret: string,
  options?: {
    encoding?: 'hex' | 'base64';
    algorithm?: string;
  }
): boolean;

export function verifyStripeStyle(
  rawBody: string | Buffer,
  signatureHeader: string,
  secret: string,
  toleranceSeconds?: number
): boolean;
