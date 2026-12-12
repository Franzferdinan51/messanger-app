// Generates spec/vectors.json — the interop contract for all QuackSecure implementations.
// Run: node scripts/gen-vectors.mjs
import crypto from 'node:crypto';
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const toHex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Buffer.from(h, 'hex');
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const be64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const sha256 = (...parts) => crypto.createHash('sha256')
  .update(Buffer.concat(parts.map(p => typeof p === 'string' ? Buffer.from(p, 'utf8') : p))).digest();
const hkdf = (ikm, salt, info, len) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, len));

const XPRIV = fromHex('302e020100300506032b656e04220420');
const XPUB = fromHex('302a300506032b656e032100');
const xpriv = (raw) => crypto.createPrivateKey({ key: Buffer.concat([XPRIV, raw]), format: 'der', type: 'pkcs8' });
const xpubOf = (rawPriv) => crypto.createPublicKey(xpriv(rawPriv)).export({ type: 'spki', format: 'der' }).subarray(-32);
const xshared = (rawPriv, peerPub) => crypto.diffieHellman({
  privateKey: xpriv(rawPriv),
  publicKey: crypto.createPublicKey({ key: Buffer.concat([XPUB, peerPub]), format: 'der', type: 'spki' })
});

let failures = 0;
const check = (name, gotHex, wantHex) => {
  if (gotHex !== wantHex) { failures++; console.error('MISMATCH ' + name + ' got=' + gotHex + ' want=' + wantHex); }
  else console.log('ok   ' + name);
};

function aeadSeal(alg, key, nonce, aad, data) {
  const c = crypto.createCipheriv(alg, key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
}
function aeadOpen(alg, key, nonce, aad, data) {
  const ct = data.subarray(0, data.length - 16), tag = data.subarray(data.length - 16);
  const d = crypto.createDecipheriv(alg, key, nonce, { authTagLength: 16 });
  d.setAAD(aad); d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}

// --- known-answer checks (RFC / standard) ---
check('sha256("")', toHex(sha256('')), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
check('sha256("abc")', toHex(sha256('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

const tc1Ikm = Buffer.alloc(22, 0x0b);
const tc1Okm = hkdf(tc1Ikm, fromHex('000102030405060708090a0b0c'), fromHex('f0f1f2f3f4f5f6f7f8f9'), 42);
check('hkdf-sha256 RFC5869 TC1', toHex(tc1Okm),
  '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');

const rfcKey = fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
const rfcNonce = fromHex('070000004041424344454647');
const rfcAad = fromHex('50515253c0c1c2c3c4c5c6c7');
const rfcPt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
const rfcSealed = aeadSeal('chacha20-poly1305', rfcKey, rfcNonce, rfcAad, rfcPt);
check('chacha20poly1305 RFC7539 2.8.2 ct prefix', toHex(rfcSealed.subarray(0, 8)), 'd31a8d34648e60db');
check('chacha20poly1305 RFC7539 2.8.2 tag', toHex(rfcSealed.subarray(rfcSealed.length - 16)), '1ae10b594f09e26a7e902ecbd0600691');
check('chacha20poly1305 roundtrip', toHex(aeadOpen('chacha20-poly1305', rfcKey, rfcNonce, rfcAad, rfcSealed)), toHex(rfcPt));

// --- x25519 (RFC 7748 section 6.1 alice key + a second fixed key) ---
const aliceIkm = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
const alicePub = xpubOf(aliceIkm);
const bobIkm = sha256('QUACK-VEC-BOB-IKM');
const bobPub = xpubOf(bobIkm);
const shAB = xshared(aliceIkm, bobPub);
const shBA = xshared(bobIkm, alicePub);
check('x25519 symmetric', toHex(shAB), toHex(shBA));

// --- QUACK session derivation (suite 0x01) ---
const SALT_INIT = sha256('QUACK-V1-INIT-SALT');
const SALT_REKEY = sha256('QUACK-V1-REKEY-SALT');
const privA = sha256('QUACK-VEC-PRIV-A');
const pubA = xpubOf(privA);
const privB = sha256('QUACK-VEC-PRIV-B');
const pubB = xpubOf(privB);
const eprivA = sha256('QUACK-VEC-EPRIV-A');
const epubA = xpubOf(eprivA);
const eprivB = sha256('QUACK-VEC-EPRIV-B');
const epubB = xpubOf(eprivB);

const ikmInit = xshared(eprivA, pubB); // == xshared(privB, epubA)
check('init shared symmetric', toHex(ikmInit), toHex(xshared(privB, epubA)));
const root = hkdf(ikmInit, SALT_INIT, sha256(Buffer.concat([pubA, pubB])), 32);
const chainA0 = hkdf(root, root, 'QUACK-V1-CHAIN-A2B', 32);
const chainB0 = hkdf(root, root, 'QUACK-V1-CHAIN-B2A', 32);
const chainA1 = hkdf(chainA0, chainA0, Buffer.concat([Buffer.from('QUACK-V1-CHAIN'), be64(0)]), 32);
const chainA2 = hkdf(chainA1, chainA1, Buffer.concat([Buffer.from('QUACK-V1-CHAIN'), be64(1)]), 32);
const mk = (chain, i) => hkdf(chain, chain, Buffer.concat([Buffer.from('QUACK-V1-MSG'), be64(i)]), 32);
const nonceOf = (i) => Buffer.concat([be64(i), Buffer.alloc(4, 0)]);
const mkA0 = mk(chainA0, 0), mkA1 = mk(chainA1, 1), mkA2 = mk(chainA2, 2);
const mkB0 = mk(chainB0, 0);
const nonce0 = nonceOf(0), nonce1 = nonceOf(1), nonce2 = nonceOf(2);

// envelope framing: ver(1) suite(1) typ(1) ik_s(32) ik_r(32) len(u32be) payload
const hdr = (suite, typ, s, r) => Buffer.concat([Buffer.from([1, suite, typ]), s, r]);
const frame = (h, payload) => Buffer.concat([h, u32be(payload.length), payload]);

// INIT (plaintext): typ=1, payload = ephemeral pub
const envelopeInit = frame(hdr(1, 1, pubA, pubB), epubA);

// APP message 0 (counter 0)
const headerAB = hdr(1, 3, pubA, pubB);
const ptMsg = Buffer.from(JSON.stringify({ t: 'hello 🦆', ts: 1733960000000, id: 'vec-msg-1' }));
const ctMsg0 = aeadSeal('chacha20-poly1305', mkA0, nonce0, headerAB, ptMsg);
const envelopeApp = frame(headerAB, ctMsg0);

// APP message 1 (counter 1, advanced chain)
const ptMsg2 = Buffer.from(JSON.stringify({ t: 'second', ts: 1733960001000, id: 'vec-msg-2' }));
const ctMsg1 = aeadSeal('chacha20-poly1305', mkA1, nonce1, headerAB, ptMsg2);
const envelopeApp2 = frame(headerAB, ctMsg1);

// REKEY envelope at counter 1: payload = new ephemeral pub, encrypted
const eprivA2 = sha256('QUACK-VEC-EPRIV-A2');
const epubA2 = xpubOf(eprivA2);
const eprivB2 = sha256('QUACK-VEC-EPRIV-B2');
const epubB2 = xpubOf(eprivB2);
const ctRekey = aeadSeal('chacha20-poly1305', mkA2, nonce2, hdr(1, 2, pubA, pubB), epubA2);
const envelopeRekey = frame(hdr(1, 2, pubA, pubB), ctRekey);

// ACK envelope at counter 0: payload = BE64(7)
const ctAck = aeadSeal('chacha20-poly1305', mkB0, nonce0, hdr(1, 4, pubA, pubB), be64(7));
const envelopeAck = frame(hdr(1, 4, pubA, pubB), ctAck);

// rekey derivation
const ikmRekey = xshared(eprivA2, epubB2);
check('rekey shared symmetric', toHex(ikmRekey), toHex(xshared(eprivB2, epubA2)));
const root2 = hkdf(ikmRekey, SALT_REKEY, root, 32);
const chainA2n = hkdf(root2, root2, 'QUACK-V1-CHAIN-A2B', 32);
const chainB2n = hkdf(root2, root2, 'QUACK-V1-CHAIN-B2A', 32);

// --- suite 0x02 (P-256 ECDH + AES-256-GCM), same key-schedule shape ---
const gp = () => crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const ka = gp(), kb = gp();
const jwkA = ka.privateKey.export({ format: 'jwk' });
const jwkB = kb.privateKey.export({ format: 'jwk' });
const p256shared = (priv, pub) => crypto.diffieHellman({ privateKey: priv, publicKey: pub });
const shP256AB = p256shared(ka.privateKey, kb.publicKey);
const shP256BA = p256shared(kb.privateKey, ka.publicKey);
check('p256 shared symmetric', toHex(shP256AB), toHex(shP256BA));
const xA = Buffer.from(jwkA.x, 'base64url'); // 32-byte P-256 x coordinate = "identity" for suite 2
const xB = Buffer.from(jwkB.x, 'base64url');
const rootP = hkdf(shP256AB, SALT_INIT, sha256(Buffer.concat([xA, xB])), 32);
const chainP0 = hkdf(rootP, rootP, 'QUACK-V1-CHAIN-A2B', 32);
const mkP0 = hkdf(chainP0, chainP0, Buffer.concat([Buffer.from('QUACK-V1-MSG'), be64(0)]), 32);
const headerP = hdr(2, 3, xA, xB);
const ptP = Buffer.from(JSON.stringify({ t: 'p256 suite test', ts: 1733960002000, id: 'vec-p256-1' }));
const ctP = aeadSeal('aes-256-gcm', mkP0, nonce0, headerP, ptP);
check('aes-256-gcm roundtrip', toHex(aeadOpen('aes-256-gcm', mkP0, nonce0, headerP, ctP)), toHex(ptP));
const envelopeP256 = frame(headerP, ctP);

// --- assemble ---
const vectors = {
  spec: 'QUACK WireSpec v1',
  generated_by: 'scripts/gen-vectors.mjs (OpenSSL via Node ' + process.version + ')',
  sha256: {
    empty: { in: '', out: toHex(sha256('')) },
    abc: { in: 'abc', out: toHex(sha256('abc')) }
  },
  hkdf_sha256_rfc5869_tc1: {
    ikm: toHex(tc1Ikm), salt: '000102030405060708090a0b0c', info: 'f0f1f2f3f4f5f6f7f8f9', len: 42,
    okm: toHex(tc1Okm)
  },
  chacha20poly1305_rfc7539_2_8_2: {
    key: toHex(rfcKey), nonce: toHex(rfcNonce), aad: toHex(rfcAad),
    plaintext: rfcPt.toString('utf8'), sealed_hex: toHex(rfcSealed)
  },
  x25519: {
    alice_ikm: toHex(aliceIkm), alice_pub: toHex(alicePub),
    bob_ikm: toHex(bobIkm), bob_pub: toHex(bobPub),
    shared_ab: toHex(shAB)
  },
  quack_session_suite1: {
    ik_priv_a: toHex(privA), ik_pub_a: toHex(pubA),
    ik_priv_b: toHex(privB), ik_pub_b: toHex(pubB),
    eph_priv_a: toHex(eprivA), eph_pub_a: toHex(epubA),
    eph_priv_b: toHex(eprivB), eph_pub_b: toHex(epubB),
    salt_init: toHex(SALT_INIT), salt_rekey: toHex(SALT_REKEY),
    ikm_init: toHex(ikmInit), root: toHex(root),
    chain_a2b_0: toHex(chainA0), chain_b2a_0: toHex(chainB0),
    chain_a2b_1: toHex(chainA1), chain_a2b_2: toHex(chainA2),
    msg_key_a0: toHex(mkA0), msg_key_a1: toHex(mkA1), msg_key_a2: toHex(mkA2), msg_key_b0: toHex(mkB0),
    nonce_0: toHex(nonce0), nonce_1: toHex(nonce1), nonce_2: toHex(nonce2),
    rekey: {
      eph_priv_a2: toHex(eprivA2), eph_pub_a2: toHex(epubA2),
      eph_priv_b2: toHex(eprivB2), eph_pub_b2: toHex(epubB2),
      ikm_rekey: toHex(ikmRekey), root2: toHex(root2),
      chain_a2b_new: toHex(chainA2n), chain_b2a_new: toHex(chainB2n)
    }
  },
  envelopes: {
    init_a_to_b: toHex(envelopeInit),
    app_msg0: toHex(envelopeApp),
    app_msg0_plain: ptMsg.toString('utf8'),
    app_msg1: toHex(envelopeApp2),
    app_msg1_plain: ptMsg2.toString('utf8'),
    rekey_a_to_b: toHex(envelopeRekey),
    ack_seq7: toHex(envelopeAck)
  },
  quack_session_suite2: {
    jwk_a: jwkA, jwk_b: jwkB,
    ikm_shared: toHex(shP256AB), root: toHex(rootP), chain0: toHex(chainP0), msg_key_0: toHex(mkP0),
    envelope_app: toHex(envelopeP256), envelope_plain: ptP.toString('utf8')
  }
};
mkdirSync(join(repo, 'spec'), { recursive: true });
writeFileSync(join(repo, 'spec', 'vectors.json'), JSON.stringify(vectors, null, 2) + '\n');
if (failures > 0) { console.error(failures + ' CHECK(S) FAILED'); process.exit(1); }
console.log('wrote spec/vectors.json (' + Object.keys(vectors).length + ' sections, all checks passed)');
