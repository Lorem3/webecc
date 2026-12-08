import { getSodium, randomBytes, openChaChaStreamPush, openChaChaStreamPull, aeadEncrypt, aeadDecrypt, AEAD_EMPTY_AD, AEAD_ABYTES } from './ipaste/sodium';
import {
  createXPush, createXPull, isTextMime,
  STREAM_PLAIN_CHUNK, STREAM_ABYTES, streamPrefixHeadTotal, isPPrefix, isXPrefix,
} from './ipaste/stream-crypt';
import { openDownloadWriter, wrapUngzip } from './ipaste/common';
import { legacyRecord, mergedHistory } from './common/identity';

declare const P521: {
  keyPairFromX25519Private(priv32: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }>;
  sharedKey(scalar: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array>;
  localPublicPoint(scalar: Uint8Array): Uint8Array;
  browserPublicPoint(scalar: Uint8Array): Promise<Uint8Array>;
  takeJsPointCount(): number;
};

const TestApp = (function () {

  async function run() {
  let ec = await ECC.initEC();
  let out = document.getElementById('results')!;
  const showKeyEl = document.getElementById('showKey');
  const showIvEl = document.getElementById('showIv');
  function showKeyIv(key?: Uint8Array | null, iv?: Uint8Array | null) {
    const hex = (arr: Uint8Array) => Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
    if (showKeyEl && key) showKeyEl.textContent = hex(key);
    if (showIvEl && iv) showIvEl.textContent = hex(iv);
  }
  function log(...args:any[]){
    let s = args.map(a=>typeof a==='object'?JSON.stringify(a):String(a)).join(' ');
    console.log(s);
    out.textContent += s + '\n';
  }

  let kp1 = {
    private: '6LyQlSDo10DkAkq8wRQSKQRo4ZNuNeNLB9uj6nARaVE=',
    public:  'rR/ChB02CBQWR0rUU19WQbeR7lON+kC5OQDVjzvNpCQ='
  }
  const kp1full = await ec.generateNewKeyPair(kp1.private);
  log('=== 测试0: 同一把 32 字节私钥派生 P-521，25519 公钥不变 ===')
  log('  publicX25519:', kp1full.publicX25519 === kp1.public ? '✅' : '❌')
  log('  P-521 公钥长度:', ec.base64Decode(kp1full.public).length, ec.base64Decode(kp1full.public).length === 133 ? '✅' : '❌')
  const p521Pub = kp1full.public;
  let plaintext = 'Hello, ECC test! 你好世界';
  let encBase64 = 'BAAQACAAIAA1q7Ir29TwLtgZbQRT9WLbwaKy9ldTVyEZamsqualpec0bfmcIcxA0B7EUdiej9RNhyc9DNMG2HkqW7hzQjW/wCEfU+Idh/nGpY0heVZocDzR1tfzi+U0DpPu+E4RRPDAdMVAgTz3qs0HddWfT6lQ5';

  function toHex(arr:Uint8Array){ return Array.from(arr).map((b:number)=>{let s=b.toString(16);return s.length<2?'0'+s:s}).join(' ') }

  // ========== 测试1: 老格式 gzip+blake ==========
  log('=== 测试1: P-521 gzip 加密 ===')
  let plain1 = new TextEncoder().encode(plaintext);
  log('  输入明文:', plaintext)
  log('  输入base64:', ec.base64Encode(plain1))
  let enc0 = await ec.encrypt(p521Pub, plain1, true, 0);
  log('  输出密文byte[0]:', enc0[0], ' 长度:', enc0.length)
  log('  输出密文hex:', toHex(enc0))
  log('  输出密文base64:', ec.base64Encode(enc0))
  let dec0 = await ec.decrypt(kp1.private, enc0);
  let dec0Text = new TextDecoder().decode(dec0);
  log('  解密hex:', toHex(dec0))
  log('  解密base64:', ec.base64Encode(dec0))
  log('  解密结果:', dec0Text)
  log('  通过:', dec0Text === plaintext ? '✅' : '❌')

  // ========== 测试2: 老格式 raw+blake ==========
  log('')
  log('=== 测试2: P-521 直接加密 ===')
  let enc1 = await ec.encrypt(p521Pub, plain1, false, 0);
  log('  输入明文:', plaintext)
  log('  输出密文byte[0]:', enc1[0], ' 长度:', enc1.length)
  log('  输出密文hex:', toHex(enc1))
  log('  输出密文base64:', ec.base64Encode(enc1))
  let dec1 = await ec.decrypt(kp1.private, enc1);
  let dec1Text = new TextDecoder().decode(dec1);
  log('  解密hex:', toHex(dec1))
  log('  解密结果:', dec1Text)
  log('  通过:', dec1Text === plaintext ? '✅' : '❌')

  // ========== 测试3: 新格式 gzip+sha512 ==========
  log('')
  log('=== 测试3: P-521 gzip 再加密一次 ===')
  let enc2 = await ec.encrypt(p521Pub, plain1, true, 1);
  log('  输入明文:', plaintext)
  log('  输出密文byte[0]:', enc2[0], ' 长度:', enc2.length)
  log('  输出密文hex:', toHex(enc2))
  log('  输出密文base64:', ec.base64Encode(enc2))
  let dec2 = await ec.decrypt(kp1.private, enc2);
  let dec2Text = new TextDecoder().decode(dec2);
  log('  解密hex:', toHex(dec2))
  log('  解密结果:', dec2Text)
  log('  通过:', dec2Text === plaintext ? '✅' : '❌')

  // ========== 测试4: 新格式 raw+sha512 ==========
  log('')
  log('=== 测试4: P-521 直接加密再来一次 ===')
  let enc3 = await ec.encrypt(p521Pub, plain1, false, 1);
  log('  输入明文:', plaintext)
  log('  输出密文byte[0]:', enc3[0], ' 长度:', enc3.length)
  log('  输出密文hex:', toHex(enc3))
  log('  输出密文base64:', ec.base64Encode(enc3))
  let dec3 = await ec.decrypt(kp1.private, enc3);
  let dec3Text = new TextDecoder().decode(dec3);
  log('  解密hex:', toHex(dec3))
  log('  解密结果:', dec3Text)
  log('  通过:', dec3Text === plaintext ? '✅' : '❌')

  let encBase64_2 = 'BAAQACAAIAAklMYcyU7p6dHXjFVu5YX6ImGKJ4w/vPGrMn3yeaEIFeOPcoT4EHKFO8bYEHS4msqkWT/fb8swwd1CTtfI+ayjCEPohAtwKMhOIunFCpIQXI7nPa3fTDb/RCCV5T4zNQmLp5Nned4wCyYNJHEBZA/D';

  // ========== 测试5: 解密外部老格式密文 ==========
  log('')
  log('=== 测试5: 解密外部老格式密文 ===')
  let extPlain = '123abc123abc';
  let extData = ec.base64Decode(encBase64);
  log('  输入base64:', encBase64)
  log('  输入hex:', toHex(extData))
  log('  输入byte[0]:', extData[0], ' 长度:', extData.length)
  try {
    let decExt = await ec.decrypt(kp1.private, extData);
    let decExtText = new TextDecoder().decode(decExt);
    log('  解密hex:', toHex(decExt))
    log('  解密base64:', ec.base64Encode(decExt))
    log('  解密结果:', decExtText)
    log('  通过:', decExtText === extPlain ? '✅' : '❌')
  } catch(e) {
    log('  解密失败:', e)
  }

  // ========== 测试6: 解密第二条外部密文 ==========
  log('')
  log('=== 测试6: 解密第二条外部老格式密文 ===')
  let extData2 = ec.base64Decode(encBase64_2);
  log('  输入base64:', encBase64_2)
  log('  输入hex:', toHex(extData2))
  log('  输入byte[0]:', extData2[0], ' 长度:', extData2.length)
  try {
    let decExt2 = await ec.decrypt(kp1.private, extData2);
    let decExt2Text = new TextDecoder().decode(decExt2);
    log('  解密hex:', toHex(decExt2))
    log('  解密base64:', ec.base64Encode(decExt2))
    log('  解密结果:', decExt2Text)
  } catch(e) {
    log('  解密失败:', e)
  }

  // ========== 测试7: 格式隔离(篡改byte[0]) ==========
  log('')
  log('=== 测试8: 格式隔离 (篡改新格式byte[0] → MAC失败) ===')
  let enc2_tampered = new Uint8Array(enc2)
  enc2_tampered[0] = 4
  log('  篡改后byte[0]:', enc2_tampered[0], '(强制Blake2b路径)')
  try {
    await ec.decrypt(kp1.private, enc2_tampered);
    log('  失败: 应抛异常但未抛')
  } catch(e) {
    log('  ✅', e)
  }

  // ========== 测试7: byte[0] 编码验证 ==========
  log('')
  log('=== 测试9: byte[0] 编码验证 ===')
  const pubLenOf = (b: Uint8Array) => b[6] | (b[7] << 8)
  log('  P-521 gzip byte[0] =', enc0[0], '(期望12)', enc0[0]===12?'✅':'❌', 'pubLen', pubLenOf(enc0), pubLenOf(enc0)===133?'✅':'❌')
  log('  P-521 raw  byte[0] =', enc1[0], '(期望13)', enc1[0]===13?'✅':'❌', 'pubLen', pubLenOf(enc1), pubLenOf(enc1)===133?'✅':'❌')
  log('  P-521 gzip byte[0] =', enc2[0], '(期望12)', enc2[0]===12?'✅':'❌', 'pubLen', pubLenOf(enc2), pubLenOf(enc2)===133?'✅':'❌')
  log('  P-521 raw  byte[0] =', enc3[0], '(期望13)', enc3[0]===13?'✅':'❌', 'pubLen', pubLenOf(enc3), pubLenOf(enc3)===133?'✅':'❌')

  // ========== 测试10: 短语生成密钥对验证 ==========
  log('')
  log('=== 测试10: 短语生成密钥对验证 ===')

  async function deriveKeyFromPhrase(phrase: string): Promise<Uint8Array> {
    const substl = crypto.subtle;
    const keyRaw = new TextEncoder().encode(phrase);
    const key = await substl.importKey('raw', keyRaw, 'PBKDF2', false, ['deriveBits']);
    const salt = 'The California sea lion (Zalophus californianus) is a coastal species of eared seal native to western North America. It is one of six species of sea lion. Its natural habitat ranges from southeast Alaska to central Mexico, including the Gulf of California. This female sea lion was photographed next to a western gull in Scripps Park in the neighborhood of La Jolla in San Diego, California. [2022-04-07 wikipedia]';
    const pbkdf2 = {
      name: 'PBKDF2',
      hash: 'SHA-256',
      iterations: 123456,
      salt: new TextEncoder().encode(salt),
    };
    const af = await substl.deriveBits(pbkdf2, key, 256);
    return new Uint8Array(af);
  }

  // 测试短语 "1"
  const phrase1 = '1';
  const key1 = await deriveKeyFromPhrase(phrase1);
  const kp_phrase1 = await ec.generateNewKeyPair(ec.base64Encode(key1));
  const expectedPub1 = 'rWCkvGnhH2lhzPyvexc1f55+vg7H0f4YDFz4PU2u/jg=';
  const expectedPriv1 = 'KBPQElULJTMprpBREalJfo4QiM+qnDIwWUZAGZOmfnY=';
  log('  短语 "1":')
  log('    25519公钥:', kp_phrase1.publicX25519, kp_phrase1.publicX25519 === expectedPub1 ? '✅' : '❌')
  log('    私钥:', kp_phrase1.private, kp_phrase1.private === expectedPriv1 ? '✅' : '❌')
  log('    P-521公钥长度:', ec.base64Decode(kp_phrase1.public).length === 133 ? '✅' : '❌')

  // 测试短语 "abc222"
  const phrase2 = 'abc222';
  const key2 = await deriveKeyFromPhrase(phrase2);
  const kp_phrase2 = await ec.generateNewKeyPair(ec.base64Encode(key2));
  const expectedPub2 = 'aZTV3Mf57P00chbhZbqd1koqJo3HWpXxHHmhv/oxW14=';
  const expectedPriv2 = 'qN5ColpRMzOod6C2MA9DYqV1KJZWMmDQYY6ziAqoK2U=';
  log('  短语 "abc222":')
  log('    25519公钥:', kp_phrase2.publicX25519, kp_phrase2.publicX25519 === expectedPub2 ? '✅' : '❌')
  log('    私钥:', kp_phrase2.private, kp_phrase2.private === expectedPriv2 ? '✅' : '❌')
  log('    P-521公钥长度:', ec.base64Decode(kp_phrase2.public).length === 133 ? '✅' : '❌')

  // ========== 测试11: CBC 解密兼容性测试 ==========
  log('')
  log('=== 测试11: CBC 解密兼容性测试 ===')
  const cbcCipherB64 = 'DAAQACAAIADMod0xzoR8336Q9cnmmu9kZyFOXgq3IKwj74J/vn/zJNxe2k/1jfFszUJqBDCFr7qnOFtMX/JjccJx/+KRZRYzvaOWNwUB59fv3rnenlj5J2XZzlfFyNahrFYWqU3kJo8tnXTiMx31nNy2d6WAETlU'
  const cbcPrivKey = 'SLddu5s1gMMY3mGTL8tIL2K53eFkyUxknXdVRgqNWEM='
  const cbcData = ec.base64Decode(cbcCipherB64)
  log('  输入byte[0]:', cbcData[0], '(bit1=' + ((cbcData[0] & 2) >> 1) + ', header IV长度=' + (cbcData[2] | (cbcData[3] << 8)) + ')')
  try {
    const decCbc = await ec.decrypt(cbcPrivKey, cbcData)
    log('  解密hex:', toHex(decCbc))
    log('  解密base64:', ec.base64Encode(decCbc))
    log('  解密长度:', decCbc.length)
    log('  ✅ CBC 解密成功')
  } catch(e) {
    log('  ❌ CBC 解密失败:', e)
  }

  function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }

  try {
    const na = await getSodium();
    const toHexC = (arr: Uint8Array) => Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('')

    // ========== 测试12: 增量 AEAD 流式 == 一次性 ==========
    log('')
    log('=== 测试12: crypto_aead_xchacha20poly1305_ietf 增量流式与一次性一致 ===')
    const ssKey = randomBytes(na, 32);
    const ssPtText = [
      "The California sea lion (Zalophus californianus) is a coastal eared seal native to western North America.",
      "Its natural habitat ranges from southeast Alaska to central Mexico, including the Gulf of California.",
      "Sea lions are known for their intelligence, playfulness, and noisy barking; they gather in colonies on docks and beaches.",
      "Adult males can weigh over 350 kilograms and develop a distinctive sagittal crest as they mature.",
      "They hunt fish and cephalopods, diving repeatedly and using whiskers to sense prey in murky water.",
      "Conservation status improved after hunting bans, though they still face entanglement, pollution, and climate-driven prey shifts.",
      "Researchers track movement with tags and study how shipping noise and warming oceans affect foraging and breeding.",
      "This long plaintext exercises multi-chunk encrypt_init/update/final identical to one-shot encrypt.",
      "附加中文段落：增量流式每块立即出密文，末尾一个 16 字节 tag，须与一次性 encrypt 完全一致。",
      "再补一段内容以保证长度足够：0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz !@#$%^&*()_+-=[]{}|;:',.<>/?~`",
    ].join(' ');
    const ssPt = new TextEncoder().encode(ssPtText);

    log('  --- 加密 ---')
    log('  明文:', ssPtText)
    log('  明文长度:', ssPt.length)
    log('  key hex:', toHexC(ssKey))
    const ssEnc = openChaChaStreamPush(na, ssKey);
    log('  iv hex:', toHexC(ssEnc.header))
    showKeyIv(ssKey, ssEnc.header)
    const chunkN = 4;
    const chunkSize = Math.ceil(ssPt.length / chunkN);
    const cipherChunks: Uint8Array[] = [];
    for (let i = 0; i < chunkN; i++) {
      const start = i * chunkSize;
      if (start >= ssPt.length) break;
      const end = Math.min(start + chunkSize, ssPt.length);
      cipherChunks.push(ssEnc.push(ssPt.subarray(start, end), end >= ssPt.length));
    }
    const ssCtLen = cipherChunks.reduce((n, c) => n + c.length, 0);
    const ssCt = new Uint8Array(ssCtLen);
    { let o = 0; for (const c of cipherChunks) { ssCt.set(c, o); o += c.length; } }
    const oneShotCt = aeadEncrypt(na, ssPt, AEAD_EMPTY_AD, ssEnc.header, ssKey);
    log('  密文 hex:', toHexC(ssCt))
    log('  分块数:', cipherChunks.length, '末尾 tag:', AEAD_ABYTES, '密文长度:', ssCt.length)
    log('  流式==一次性密文:', eqBytes(ssCt, oneShotCt) ? '✅' : '❌')
    log('  总长=明文+16:', ssCt.length === ssPt.length + AEAD_ABYTES ? '✅' : '❌')

    log('  --- 解密 ---')
    log('  key hex:', toHexC(ssKey))
    log('  iv hex:', toHexC(ssEnc.header))
    const ssDec = openChaChaStreamPull(na, ssKey, ssEnc.header);
    // 非末块 update；末块含 tag
    const plainParts: Uint8Array[] = [];
    for (let i = 0; i < cipherChunks.length; i++) {
      const last = i === cipherChunks.length - 1;
      if (!last) {
        plainParts.push(ssDec.update(cipherChunks[i]));
      } else {
        const lastChunk = cipherChunks[i];
        if (lastChunk.length >= AEAD_ABYTES) {
          const body = lastChunk.subarray(0, lastChunk.length - AEAD_ABYTES);
          const tag = lastChunk.subarray(lastChunk.length - AEAD_ABYTES);
          if (body.length) plainParts.push(ssDec.update(body));
          ssDec.final(tag);
        }
      }
    }
    const ssOut = new Uint8Array(plainParts.reduce((n, p) => n + p.length, 0));
    { let o = 0; for (const p of plainParts) { ssOut.set(p, o); o += p.length; } }
    const oneShotPt = aeadDecrypt(na, oneShotCt, AEAD_EMPTY_AD, ssEnc.header, ssKey);
    log('  解密明文:', new TextDecoder().decode(ssOut))
    log('  流式解密==明文:', eqBytes(ssOut, ssPt) ? '✅' : '❌')
    log('  一次性解密==明文:', eqBytes(oneShotPt, ssPt) ? '✅' : '❌')
    log('  加密引擎: libsodium.wasm encrypt_init/update/final')

    // ========== 测试13: 增量 AEAD 往返 / 空消息 / 篡改 ==========
    log('')
    log('=== 测试13: crypto_aead_xchacha20poly1305_ietf 往返与篡改 ===')
    const rndKey = randomBytes(na, 32);
    const rndPt = new TextEncoder().encode(ssPtText + ' | ' + plaintext);
    const enc1 = openChaChaStreamPush(na, rndKey);
    log('  明文长度:', rndPt.length)
    log('  key hex:', toHexC(rndKey))
    log('  iv hex:', toHexC(enc1.header))
    showKeyIv(rndKey, enc1.header)
    const rndParts: Uint8Array[] = [];
    const step = Math.ceil(rndPt.length / 3);
    for (let i = 0; i < rndPt.length; i += step) {
      const end = Math.min(i + step, rndPt.length);
      rndParts.push(enc1.push(rndPt.subarray(i, end), end >= rndPt.length));
    }
    const rndCt = new Uint8Array(rndParts.reduce((n, c) => n + c.length, 0));
    { let o = 0; for (const c of rndParts) { rndCt.set(c, o); o += c.length; } }
    const oneRnd = aeadEncrypt(na, rndPt, AEAD_EMPTY_AD, enc1.header, rndKey);
    log('  密文 hex:', toHexC(rndCt))
    log('  流式==一次性:', eqBytes(rndCt, oneRnd) ? '✅' : '❌')
    const dec1 = openChaChaStreamPull(na, rndKey, enc1.header);
    const { message: rndBack } = dec1.pull(rndCt, true);
    log('  随机往返:', eqBytes(rndBack, rndPt) ? '✅' : '❌',
      'overhead', rndCt.length - rndPt.length, '(期望' + AEAD_ABYTES + ')')

    const encEmpty = openChaChaStreamPush(na, rndKey);
    const emptyCt = encEmpty.push(new Uint8Array(0), true);
    const emptyOne = aeadEncrypt(na, new Uint8Array(0), AEAD_EMPTY_AD, encEmpty.header, rndKey);
    const decEmpty = openChaChaStreamPull(na, rndKey, encEmpty.header);
    const emptyPt = decEmpty.pull(emptyCt, true);
    log('  空消息:', emptyCt.length === AEAD_ABYTES && eqBytes(emptyCt, emptyOne) && emptyPt.message.length === 0 ? '✅' : '❌')

    const badCt = rndCt.slice();
    badCt[0] ^= 1;
    try {
      openChaChaStreamPull(na, rndKey, enc1.header).pull(badCt, true);
      log('  密文篡改: 应失败但未失败 ❌')
    } catch {
      log('  密文篡改: ✅ 拒绝')
    }

    // ========== 测试14: 增量 AEAD + ECDH 头 0x0F ==========
    log('')
    log('=== 测试14: crypto_aead_xchacha20poly1305_ietf 增量流式 + ECDH 头 ===')
    const keys = await ec.deriveEcdhStreamKeys(p521Pub);
    const ssPush = openChaChaStreamPush(na, keys.streamKey);
    log('  key hex:', toHexC(keys.streamKey))
    log('  iv hex:', toHexC(ssPush.header))
    showKeyIv(keys.streamKey, ssPush.header)
    log('  header 长度:', ssPush.header.length, '(期望24)', ssPush.header.length === 24 ? '✅' : '❌')
    log('  abytes:', ssPush.abytes, '(期望16)', ssPush.abytes === AEAD_ABYTES ? '✅' : '❌')
    const head = await ec.assembleEcdhStreamHead(ssPush.header, keys.tmpPub, keys.macKey);
    log('  Layer1 byte[0]:', head[0], '(期望15/0x0F)', head[0] === 0x0F ? '✅' : '❌')
    log('  Layer1 长度:', head.length, '(期望197)', head.length === 197 ? '✅' : '❌')
    log('  tmpPub 长度:', head[6] | (head[7] << 8), (head[6] | (head[7] << 8)) === 133 ? '✅' : '❌')
    const opened = await ec.openEcdhStreamHead(kp1.private, head);
    log('  打开头 streamKey:', eqBytes(opened.streamKey, keys.streamKey) ? '✅' : '❌')
    log('  打开头 header:', eqBytes(opened.ssHeader, ssPush.header) ? '✅' : '❌')
    log('  isZip(raw 0x0F):', opened.isZip === false ? '✅' : '❌')

    const parts = [
      new Uint8Array(1024).fill(0x11),
      new Uint8Array(777).fill(0x22),
      new TextEncoder().encode('last-chunk 你好'),
    ];
    const allPlain = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    { let o = 0; for (const p of parts) { allPlain.set(p, o); o += p.length; } }
    const ciphers: Uint8Array[] = [];
    for (let i = 0; i < parts.length; i++) {
      ciphers.push(ssPush.push(parts[i], i === parts.length - 1));
    }
    const streamBody = new Uint8Array(ciphers.reduce((n, c) => n + c.length, 0));
    { let o = 0; for (const c of ciphers) { streamBody.set(c, o); o += c.length; } }
    const oneBody = aeadEncrypt(na, allPlain, AEAD_EMPTY_AD, ssPush.header, keys.streamKey);
    log('  明文长度:', allPlain.length)
    log('  key hex:', toHexC(keys.streamKey))
    log('  iv hex:', toHexC(ssPush.header))
    log('  密文 hex:', toHexC(streamBody))
    log('  每块密文长度:', ciphers.map(c => c.length).join(','))
    log('  流式body==一次性:', eqBytes(streamBody, oneBody) ? '✅' : '❌')
    log('  总长=明文+16:', streamBody.length === allPlain.length + AEAD_ABYTES ? '✅' : '❌')

    const ssPull = openChaChaStreamPull(na, opened.streamKey, opened.ssHeader);
    const { message: plainAll } = ssPull.pull(streamBody, true);
    log('  分块往返:', eqBytes(plainAll, allPlain) ? '✅' : '❌')
    log('  一次性解密:', eqBytes(aeadDecrypt(na, oneBody, AEAD_EMPTY_AD, opened.ssHeader, opened.streamKey), allPlain) ? '✅' : '❌')

    const badChunk = streamBody.slice();
    badChunk[0] ^= 1;
    try {
      openChaChaStreamPull(na, opened.streamKey, opened.ssHeader).pull(badChunk, true);
      log('  分块篡改: 应失败但未失败 ❌')
    } catch {
      log('  分块篡改: ✅ 拒绝')
    }
    const badHead = head.slice();
    badHead[40] ^= 1;
    try {
      await ec.openEcdhStreamHead(kp1.private, badHead);
      log('  头 MAC 篡改: 应失败但未失败 ❌')
    } catch (e) {
      log('  头 MAC 篡改: ✅', e)
    }

    // ========== 测试14b: X. 选文件加密/解密（固定密钥；FS Access 或 Blob 回退）==========
    log('')
    log('=== 测试14b: X. 流式选文件（文本 MIME → gzip+0x0E）===')
    const kp14b = {
      private: 'KJ69pcdMyroehSiBsjS9PWY51zwn5zi5XsZthQFZTFA=',
      public: '5vuYVbe+b88u/orMF+oHdziovSh+PIfArfiMG2e7NE8=',
    };
    const salt14b = 'test14b';
    const hasSavePicker = typeof (window as any).showSaveFilePicker === 'function';
    const ua = navigator.userAgent;
    const isBrave = !!(navigator as any).brave || /Brave/i.test(ua);
    log('  固定 pubKey:', kp14b.public)
    log('  固定 priKey:', kp14b.private)
    log('  固定 salt:', salt14b)
    log('  先选文件，再点「加密」或「解密」')
    log('  location:', location.href)
    log('  isSecureContext:', String(window.isSecureContext))
    log('  showSaveFilePicker:', hasSavePicker ? '可用 → 另存为流式 (mode=fs)' : '不可用 → 将回退 Blob 下载 (mode=blob)')
    if (!hasSavePicker) {
      if (isBrave || /Chrome\//i.test(ua)) {
        log('  Brave 可开: brave://flags/#file-system-access-api → Enabled → Relaunch')
      }
    }

    const logSinkMode = (mode: 'fs' | 'blob') => {
      if (mode === 'fs') log('  写入模式: fs（showSaveFilePicker + createWritable，流式落盘）')
      else log('  写入模式: blob 回退（内存拼装 + <a download>，非整文件流式落盘）')
    };

    const encInput = document.getElementById('test14bEncFile') as HTMLInputElement | null;
    const decInput = document.getElementById('test14bDecFile') as HTMLInputElement | null;
    const encBtn = document.getElementById('test14bEncBtn') as HTMLButtonElement | null;
    const decBtn = document.getElementById('test14bDecBtn') as HTMLButtonElement | null;

    if (encBtn && encInput) {
      encBtn.addEventListener('click', async (ev) => {
        ev.preventDefault();
        const file = encInput.files?.[0];
        if (!file) {
          log('  请先选择源文件')
          return;
        }
        const outName = file.name + '.xenc';
        // click 手势内立刻开 writer（有 API 则弹另存为，否则 blob 回退）
        let sink: Awaited<ReturnType<typeof openDownloadWriter>> | null = null;
        try {
          sink = await openDownloadWriter(outName);
          logSinkMode(sink.mode);
          const zipFirst = isTextMime(file.type, file.name);
          log('')
          log('--- 14b 加密 ---')
          log('  文件:', file.name, 'size=', file.size, 'type=', file.type || '(empty)')
          log('  zipFirst(isTextMime):', zipFirst, zipFirst ? '→ Layer1 0x0E' : '→ Layer1 0x0F')
          const kp14p = await ec.generateNewKeyPair(kp14b.private);
          log('  25519 公钥保持:', kp14p.publicX25519 === kp14b.public ? '✅' : '❌')
          const { prefixAndEncHead, push } = await createXPush(ec, kp14b.public, salt14b, zipFirst, kp14p.public);
          const { generateContentKey, aesGcmDecrypt } = await import('./ipaste/common');
          const contentKey = await generateContentKey(salt14b, salt14b);
          const layer1 = new Uint8Array(await aesGcmDecrypt(prefixAndEncHead.subarray(2), contentKey));
          log('  Layer1 byte[0]:', layer1[0], zipFirst ? '(期望14/0x0E)' : '(期望15/0x0F)',
            layer1[0] === (zipFirst ? 0x0E : 0x0F) ? '✅' : '❌')

          await sink.write(prefixAndEncHead);
          let written = prefixAndEncHead.length;
          let offset = 0;
          if (file.size === 0) {
            const cipher = await push(new Uint8Array(0), true);
            if (cipher.length) { await sink.write(cipher); written += cipher.length; }
          } else {
            while (offset < file.size) {
              const end = Math.min(offset + STREAM_PLAIN_CHUNK, file.size);
              const buf = new Uint8Array(await file.slice(offset, end).arrayBuffer());
              const cipher = await push(buf, end >= file.size);
              if (cipher.length) { await sink.write(cipher); written += cipher.length; }
              offset = end;
            }
          }
          const mode = sink.mode;
          await sink.close();
          sink = null;
          log('  密文长度:', written, mode === 'fs' ? '已流式写入' : '已 Blob 下载', outName, '✅')
        } catch (e: any) {
          try { await sink?.abort(); } catch { /* ignore */ }
          if (e?.name === 'AbortError') log('  用户取消另存为')
          else log('  加密失败 ❌', e?.name || '', e?.message || e)
        }
      });
    } else {
      log('  ❌ 未找到加密按钮/文件框 (test14bEncBtn / test14bEncFile)')
    }

    if (decBtn && decInput) {
      decBtn.addEventListener('click', async (ev) => {
        ev.preventDefault();
        const file = decInput.files?.[0];
        if (!file) {
          log('  请先选择密文文件')
          return;
        }
        let outName = file.name.replace(/\.xenc$/i, '');
        if (outName === file.name) outName = file.name + '.dec';
        let sink: Awaited<ReturnType<typeof openDownloadWriter>> | null = null;
        let out: Awaited<ReturnType<typeof openDownloadWriter>> | null = null;
        try {
          sink = await openDownloadWriter(outName);
          logSinkMode(sink.mode);
          log('')
          log('--- 14b 解密 ---')
          log('  文件:', file.name, 'size=', file.size)
          const magic = new Uint8Array(await file.slice(0, 2).arrayBuffer());
          const headTotal = streamPrefixHeadTotal(magic);
          if (!(isPPrefix(magic) || isXPrefix(magic))) throw new Error('不是有效的流式密文（缺 P. 或 X. 头）');
          if (file.size < headTotal) throw new Error('不是有效的流式密文（太短）');
          const prefixAndEncHead = new Uint8Array(await file.slice(0, headTotal).arrayBuffer());

          const { update, final, isZip, abytes } = await createXPull(
            ec, kp14b.private, kp14b.public, salt14b, prefixAndEncHead
          );
          log('  isZip:', isZip, isZip ? '(将 ungzip)' : '(raw)', 'abytes=', abytes || STREAM_ABYTES)
          out = wrapUngzip(sink, isZip);
          const mode = out.mode;
          sink = null;

          const tagLen = abytes || STREAM_ABYTES;
          const bodyLen = file.size - headTotal;
          if (bodyLen < tagLen) throw new Error('密文 body 过短');
          const cipherLen = bodyLen - tagLen;
          const CHUNK = 1024 * 1024;
          let offset = headTotal;
          let plainWritten = 0;
          let cipherRead = 0;
          while (cipherRead < cipherLen) {
            const take = Math.min(CHUNK, cipherLen - cipherRead);
            const cipher = new Uint8Array(await file.slice(offset, offset + take).arrayBuffer());
            const msg = update(cipher);
            if (msg.length) { await out.write(msg); plainWritten += msg.length; }
            offset += cipher.length;
            cipherRead += cipher.length;
          }
          const tag = new Uint8Array(await file.slice(offset, offset + tagLen).arrayBuffer());
          const last = final(tag);
          if (last.length) { await out.write(last); plainWritten += last.length; }
          await out.close();
          out = null;
          log(
            '  明文写入约:', plainWritten,
            isZip ? '(gzip 前累计；落盘为解压后)' : '',
            mode === 'fs' ? '已流式写入' : '已 Blob 下载',
            outName, '✅'
          )
        } catch (e: any) {
          try { await out?.abort(); } catch { /* ignore */ }
          try { await sink?.abort(); } catch { /* ignore */ }
          if (e?.name === 'AbortError') log('  用户取消另存为')
          else log('  解密失败 ❌', e?.name || '', e?.message || e)
        }
      });
    } else {
      log('  ❌ 未找到解密按钮/文件框 (test14bDecBtn / test14bDecFile)')
    }
  } catch (e) {
    log('')
    log('=== XChaCha20-Poly1305 测试失败 ===')
    log('  ❌', e)
  }

  // ========== 测试15: hash-wasm 流式 HMAC-SHA512 == WebCrypto ==========
  log('')
  log('=== 测试15: hash-wasm 流式 HMAC-SHA512 == WebCrypto ===')
  try {
    const { createHMAC, createSHA512 } = await import('hash-wasm');
    const salt = 'test-salt-hmac';
    const keyBytes = new TextEncoder().encode('phash' + salt);
    const chunks = [
      new Uint8Array(1024).fill(0x41),
      new TextEncoder().encode('middle chunk 你好 HMAC-SHA512'),
      new Uint8Array(777).fill(0x5a),
      new Uint8Array(0),
      new TextEncoder().encode('tail'),
    ];
    const all = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
    { let o = 0; for (const c of chunks) { all.set(c, o); o += c.length; } }

    const cryptoKey = await crypto.subtle.importKey(
      'raw', keyBytes, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']
    );
    const webFull = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, all));

    const hmac = await createHMAC(createSHA512(), keyBytes);
    hmac.init();
    for (const c of chunks) hmac.update(c);
    const wasmFull = hmac.digest('binary');

    log('  明文总长:', all.length, '分块数:', chunks.length)
    log('  WebCrypto digest hex:', toHex(webFull.slice(0, 16)), '...')
    log('  hash-wasm digest hex:', toHex(wasmFull.slice(0, 16)), '...')
    log('  全量 64B 一致:', eqBytes(webFull, wasmFull) ? '✅' : '❌')
    log('  前 32B（phash）一致:', eqBytes(webFull.slice(0, 32), wasmFull.slice(0, 32)) ? '✅' : '❌')

    const hmacEmpty = await createHMAC(createSHA512(), keyBytes);
    hmacEmpty.init();
    hmacEmpty.update(new Uint8Array(0));
    const wasmEmpty = hmacEmpty.digest('binary');
    const webEmpty = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, new Uint8Array(0)));
    log('  空消息一致:', eqBytes(webEmpty, wasmEmpty) ? '✅' : '❌')

    // 逐字节流式 vs 一次 update
    const hmacByte = await createHMAC(createSHA512(), keyBytes);
    hmacByte.init();
    for (let i = 0; i < all.length; i++) hmacByte.update(all.subarray(i, i + 1));
    const wasmByte = hmacByte.digest('binary');
    log('  逐字节流式==WebCrypto:', eqBytes(webFull, wasmByte) ? '✅' : '❌')

    const allOk = eqBytes(webFull, wasmFull)
      && eqBytes(webFull.slice(0, 32), wasmFull.slice(0, 32))
      && eqBytes(webEmpty, wasmEmpty)
      && eqBytes(webFull, wasmByte);
    log('  通过:', allOk ? '✅' : '❌')
  } catch (e) {
    log('  ❌', e)
  }

  // ========== 测试16: 无公钥点的 PKCS#8 导入后再导出 x,y ==========
  log('')
  log('=== 测试16: 无公钥点的 PKCS#8 导入后再导出 x,y ===')
  log('  浏览器:', navigator.userAgent)
  try {
    const derLen = (len: number) => len < 128 ? Uint8Array.of(len) : Uint8Array.of(0x81, len);
    const tlv = (tag: number, body: Uint8Array) => {
      const len = derLen(body.length);
      const out = new Uint8Array(1 + len.length + body.length);
      out[0] = tag;
      out.set(len, 1);
      out.set(body, 1 + len.length);
      return out;
    };
    const concat = (parts: Uint8Array[]) => {
      const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
      let o = 0;
      for (const p of parts) { out.set(p, o); o += p.length; }
      return out;
    };
    const b64urlToBytes = (s: string) => {
      const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
      const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    };
    const pair = await P521.keyPairFromX25519Private(ec.base64Decode(kp1full.private));
    const ecPriv = tlv(0x30, concat([
      Uint8Array.of(0x02, 0x01, 0x01),
      tlv(0x04, pair.scalar),
    ]));
    const alg = Uint8Array.of(
      0x30, 0x10,
      0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
      0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23
    );
    const pkcs8 = tlv(0x30, concat([
      Uint8Array.of(0x02, 0x01, 0x00),
      alg,
      tlv(0x04, ecPriv),
    ]));
    const scalarCopy = pair.scalar.slice();
    const bitBody = new Uint8Array(1 + pair.public.length);
    bitBody.set(pair.public, 1);
    const ecPrivWithPoint = tlv(0x30, concat([
      Uint8Array.of(0x02, 0x01, 0x01),
      tlv(0x04, scalarCopy),
      tlv(0xa1, tlv(0x03, bitBody)),
    ]));
    const pkcs8WithPoint = tlv(0x30, concat([
      Uint8Array.of(0x02, 0x01, 0x00),
      alg,
      tlv(0x04, ecPrivWithPoint),
    ]));
    pair.scalar.fill(0);
    scalarCopy.fill(0);
    const containsPoint = (bytes: Uint8Array, point: Uint8Array) => {
      if (bytes.length < point.length) return false;
      for (let i = 0; i + point.length <= bytes.length; i++) {
        let ok = true;
        for (let j = 0; j < point.length; j++) if (bytes[i + j] !== point[j]) { ok = false; break; }
        if (ok) return true;
      }
      return false;
    };
    const tryExports = async (label: string, der: Uint8Array) => {
      let key: CryptoKey;
      try {
        key = await crypto.subtle.importKey(
          'pkcs8', der, { name: 'ECDH', namedCurve: 'P-521' }, true, ['deriveBits']
        );
      } catch (e: any) {
        log('  ', label, '导入失败:', e?.name || '', e?.message || e)
        return;
      }
      log('  ', label, '导入: ✅')
      for (const fmt of ['jwk', 'pkcs8', 'spki', 'raw'] as const) {
        try {
          const exp = await crypto.subtle.exportKey(fmt, key);
          if (fmt === 'jwk') {
            const jwk = exp as JsonWebKey;
            if (!jwk.x || !jwk.y) {
              log('    导出 jwk: 没有 x,y')
              continue;
            }
            const x = b64urlToBytes(jwk.x);
            const y = b64urlToBytes(jwk.y);
            const got = new Uint8Array(1 + x.length + y.length);
            got[0] = 0x04;
            got.set(x, 1);
            got.set(y, 1 + x.length);
            log('    导出 jwk x,y 长度:', x.length, y.length, '与本地公钥一致:', eqBytes(got, pair.public) ? '✅' : '❌')
          } else {
            const bytes = new Uint8Array(exp as ArrayBuffer);
            log('    导出', fmt, '长度:', bytes.length, '含本地公钥:', containsPoint(bytes, pair.public) ? '✅' : '❌')
          }
        } catch (e: any) {
          log('    导出', fmt, '失败:', e?.name || '', e?.message || e)
        }
      }
    };
    await tryExports('无公钥点', pkcs8);
    await tryExports('内嵌公钥点', pkcs8WithPoint);
  } catch (e: any) {
    log('  导入失败:', e?.name || '', e?.message || e)
  }

  // ========== 测试17: JS 点乘与 WebCrypto PKCS#8 公钥是否一致 ==========
  log('')
  log('=== 测试17: JS 点乘与 WebCrypto PKCS#8 公钥是否一致 ===')
  try {
    P521.takeJsPointCount();
    const pair17 = await P521.keyPairFromX25519Private(ec.base64Decode(kp1full.private));
    const jsPublic = P521.takeJsPointCount();
    const scalar17 = pair17.scalar.slice();
    P521.takeJsPointCount();
    let sharedOk = false;
    try {
      const shared = await P521.sharedKey(scalar17, pair17.public);
      sharedOk = shared.length === 66;
    } catch (e: any) {
      log('  sharedKey 失败:', e?.name || '', e?.message || e)
    }
    const jsShared = P521.takeJsPointCount();
    const local = P521.localPublicPoint(scalar17);
    let browserPoint: Uint8Array | null = null;
    try {
      browserPoint = await P521.browserPublicPoint(scalar17);
    } catch (e: any) {
      log('  WebCrypto 不能从标量导出公钥:', e?.name || '', e?.message || e)
    }
    scalar17.fill(0);
    pair17.scalar.fill(0);
    if (browserPoint) {
      log('  JS 与 WebCrypto 一致:', eqBytes(local, browserPoint) ? '✅' : '❌')
      log('  生产公钥与 WebCrypto 一致:', eqBytes(pair17.public, browserPoint) ? '✅' : '❌')
      log('  生成公钥时 JS 点乘次数:', jsPublic, jsPublic === 0 ? '✅' : '❌')
      log('  sharedKey 时 JS 点乘次数:', jsShared, jsShared === 0 ? '✅' : '❌')
    } else {
      log('  浏览器不支持，生产公钥与 JS 一致:', eqBytes(pair17.public, local) ? '✅' : '❌')
      log('  生成公钥时 JS 点乘次数:', jsPublic, jsPublic === 1 ? '✅' : '❌')
      log('  sharedKey 时 JS 点乘次数:', jsShared, jsShared === 1 ? '✅' : '❌')
    }
    log('  sharedKey 共享秘密 66 字节:', sharedOk ? '✅' : '❌')
  } catch (e: any) {
    log('  ❌', e?.name || '', e?.message || e)
  }

  // ========== 测试18: 新密钥对只有 P-521，66 字节私钥 ==========
  log('')
  log('=== 测试18: 新密钥对只有 P-521 ===')
  try {
    const fresh = await ec.generateNewKeyPair();
    const freshPriv = ec.base64Decode(fresh.private);
    const freshPub = ec.base64Decode(fresh.public);
    log('  私钥长度:', freshPriv.length, freshPriv.length === 66 ? '✅' : '❌')
    log('  公钥长度:', freshPub.length, freshPub[0] === 0x04 && freshPub.length === 133 ? '✅' : '❌')
    log('  无 X25519 公钥:', fresh.publicX25519 === '' ? '✅' : '❌')
    const again = await ec.generateNewKeyPair(fresh.private);
    log('  再导入公钥不变:', again.public === fresh.public ? '✅' : '❌')
    const encFresh = await ec.encrypt(fresh.public, plain1, true, 1);
    const decFresh = new TextDecoder().decode(await ec.decrypt(fresh.private, encFresh));
    log('  往返:', decFresh === plaintext ? '✅' : '❌')
    try {
      await ec.decrypt(fresh.private, ec.base64Decode(encBase64));
      log('  新私钥拒绝旧 X25519 密文: ❌')
    } catch {
      log('  新私钥拒绝旧 X25519 密文: ✅')
    }
    const seed = crypto.getRandomValues(new Uint8Array(72));
    const seeded = await ec.keyPairFromSeed(seed);
    log('  72 字节种子已清零:', seed.every((b) => b === 0) ? '✅' : '❌')
    log('  72 字节种子得到 66 字节私钥:', ec.base64Decode(seeded.private).length === 66 ? '✅' : '❌')
    log('  72 字节种子无 X25519:', seeded.publicX25519 === '' ? '✅' : '❌')
    freshPriv.fill(0);
  } catch (e: any) {
    log('  ❌', e?.name || '', e?.message || e)
  }

  // ========== 测试19: 转换后的旧索引用书签里的 key，不再用公钥重算 ==========
  log('')
  log('=== 测试19: 存好的旧 D1 key ===')
  try {
    const calls: string[] = [];
    const rows = await mergedHistory(
      async (id) => {
        calls.push(id);
        if (id === 'salt-a') return [{ timeString: '2020-01-01T00:00:00.000Z', note: 'new' }];
        throw new Error('should not derive ' + id);
      },
      'salt-a',
      'old-pub',
      {
        key: 'stored-key',
        fetch: async (key) => {
          calls.push('direct:' + key);
          return [{ timeString: '2024-01-01T00:00:00.000Z', note: 'old' }];
        },
      },
    );
    log('  不重算旧公钥:', calls.includes('old-pub') ? '❌' : '✅')
    log('  拉 salt 和存好的 key:', calls.includes('salt-a') && calls.includes('direct:stored-key') ? '✅' : '❌')
    log('  旧行 directKey:', rows[0]?.directKey === true && rows[0]?.indexId === 'stored-key' ? '✅' : '❌')
    log('  新行仍是 salt:', rows[1]?.directKey === false && rows[1]?.indexId === 'salt-a' ? '✅' : '❌')
    log('  较新的在前:', rows[0]?.note === 'old' && rows[1]?.note === 'new' ? '✅' : '❌')
    let threw = false;
    try {
      await mergedHistory(
        async () => { throw new Error('salt down'); },
        'salt-a',
        undefined,
        { key: 'stored-key', fetch: async () => { throw new Error('old down'); } },
      );
    } catch (e: any) {
      threw = e?.message === 'salt down';
    }
    log('  两边都失败则抛出:', threw ? '✅' : '❌')
    const unlocked = await mergedHistory(
      async (id) => [{ timeString: '2019-01-01T00:00:00.000Z', note: id }],
      'salt-b',
      'old-pub',
    );
    log('  未存 key 时仍用公钥:', unlocked.length === 2 && unlocked.some((r) => r.indexId === 'old-pub' && r.directKey === false) ? '✅' : '❌')
    const nested = legacyRecord({ legacy: { pubEnc: 'enc', d1Key: 'k', d1Secret: 's' }, legacyPubEnc: 'flat', d1Key: 'flatk' });
    log('  legacy 对象优先:', nested.pubEnc === 'enc' && nested.d1Key === 'k' && nested.d1Secret === 's' ? '✅' : '❌')
    const flat = legacyRecord({ legacyPubEnc: 'enc', d1Key: 'k', d1Secret: 's' });
    log('  旧的顶层字段仍可读:', flat.pubEnc === 'enc' && flat.d1Key === 'k' && flat.d1Secret === 's' ? '✅' : '❌')
  } catch (e: any) {
    log('  ❌', e?.message || e)
  }

  }

  return { run };
})();
TestApp.run();
