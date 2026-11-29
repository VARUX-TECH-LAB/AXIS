const crypto = require('crypto');
function b64u(buf) { return Buffer.from(buf).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'); }
const header = { alg: 'HS256', typ: 'JWT' };
const payload = { actor: 'control-plane', tenant: 'acme', role: 'admin', environment: 'prod', app: 'control-plane', host: 'control-plane', exp: Math.floor(Date.now()/1000) + 300 };
const secret = 'axis-enterprise-local-jwt-demo-secret-000000000000';
const header_b = b64u(JSON.stringify(header));
const payload_b = b64u(JSON.stringify(payload));
const sig = crypto.createHmac('sha256', secret).update(header_b + '.' + payload_b).digest();
const sig_b = b64u(sig);
console.log(header_b + '.' + payload_b + '.' + sig_b);
