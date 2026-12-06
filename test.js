const crypto = require('crypto');
const { verifySignature, verifyStripeStyle } = require('./index');

const secret = 'whsec_test_secret';
const body = JSON.stringify({ event: 'payment.success', amount: 100 });

// --- Test 1: generic HMAC signature ---
const sig = crypto.createHmac('sha256', secret).update(body).digest('hex');
const test1 = verifySignature(body, sig, secret);
console.log('generic valid        :', test1, '(expect true)');

// --- Test 2: generic, wrong secret ---
const test2 = verifySignature(body, sig, 'wrong_secret');
console.log('generic wrong secret :', test2, '(expect false)');

// --- Test 3: Stripe-style valid ---
const t = Math.floor(Date.now() / 1000).toString();
const signed = `${t}.${body}`;
const v1 = crypto.createHmac('sha256', secret).update(signed).digest('hex');
const test3 = verifyStripeStyle(body, `t=${t},v1=${v1}`, secret);
console.log('stripe valid         :', test3, '(expect true)');

// --- Test 4: Stripe-style replay (old timestamp) ---
const test4 = verifyStripeStyle(body, `t=1000,v1=${v1}`, secret);
console.log('stripe stale replay  :', test4, '(expect false)');

// --- Test 5: base64 encoding option ---
const sigB64 = crypto.createHmac('sha256', secret).update(body).digest('base64');
const test5 = verifySignature(body, sigB64, secret, { encoding: 'base64' });
console.log('base64 valid         :', test5, '(expect true)');
