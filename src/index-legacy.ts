
import { jsMessages as messages } from '@i18n/js-messages';
import { isX25519Pub, layerIdentity, legacyRecord, openLegacyPub, renameOntoSaltFolder, sealLegacyPub, wrapUsesSalt, type LegacyBookmark } from './common/identity';
import { showSwitchBookmarkDialog, showUpgradeReminder } from './common/upgrade-dialog';
import { beginDriveAuth, renameLegacyDriveFolders } from './ipaste/gdrive';

const App = (function () {

  async function init() {

  type Base64Type = 'standard' | 'urlsafe' | 'auto'

  function detectBase64Type(str: string): Base64Type | null {
    const trimmed = str.replace(/\s/g, '')
    if (!trimmed) return null
    const hasUrlSafe = /[-_]/.test(trimmed)
    const hasStandard = /[+/]/.test(trimmed)
    if (hasUrlSafe && !hasStandard) return 'urlsafe'
    if (hasStandard && !hasUrlSafe) return 'standard'
    if (!hasUrlSafe && !hasStandard) {
      if (trimmed.endsWith('=')) return 'standard'
      return null
    }
    return 'standard'
  }

  function showBase64TypeModal(): Promise<Base64Type> {
    return new Promise((resolve) => {
      const overlay = document.createElement('div')
      overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.4);display:flex;align-items:center;justify-content:center;z-index:9999'

      const box = document.createElement('div')
      box.style.cssText = 'background:#fff;border-radius:12px;padding:2rem;max-width:380px;width:90%;box-shadow:0 8px 32px rgba(0,0,0,0.2)'

      const title = document.createElement('h3')
      title.textContent = messages.modalTitle
      title.style.cssText = 'margin:0 0 0.75rem;font-size:1rem;font-weight:600'

      const desc = document.createElement('p')
      desc.textContent = messages.modalDesc
      desc.style.cssText = 'margin:0 0 1rem;font-size:0.9375rem;color:var(--text-muted,#666)'

      const btnRow = document.createElement('div')
      btnRow.style.cssText = 'display:flex;gap:0.75rem;justify-content:flex-end'

      const makeBtn = (label: string, type: Base64Type, primary = false) => {
        const btn = document.createElement('button')
        btn.textContent = label
        btn.style.cssText = primary
          ? 'padding:0.5rem 1.25rem;border:none;border-radius:8px;background:#000;color:#fff;font-size:0.9375rem;cursor:pointer'
          : 'padding:0.5rem 1.25rem;border:1px solid #ccc;border-radius:8px;background:#fff;font-size:0.9375rem;cursor:pointer'
        btn.onclick = () => { document.body.removeChild(overlay); resolve(type) }
        return btn
      }

      btnRow.appendChild(makeBtn(messages.modalBtnStandard, 'standard'))
      btnRow.appendChild(makeBtn(messages.modalBtnUrlsafe, 'urlsafe', true))
      box.appendChild(title)
      box.appendChild(desc)
      box.appendChild(btnRow)
      overlay.appendChild(box)
      overlay.onclick = (e) => { if (e.target === overlay) { document.body.removeChild(overlay); resolve('standard') } }
      document.body.appendChild(overlay)
    })
  }

  const FIXED_SALT =
    "The California sea lion (Zalophus californianus) is a coastal species of eared seal native to western North America. It is one of six species of sea lion. Its natural habitat ranges from southeast Alaska to central Mexico, including the Gulf of California. This female sea lion was photographed next to a western gull in Scripps Park in the neighborhood of La Jolla in San Diego, California. [2022-04-07 wikipedia]";

  const KDF_V1 = {
    ver: "1.0",
    hash: "SHA-256",
    iterations: 123456,
  } as const;

  const KDF_V2 = {
    ver: "2.0",
    hash: "SHA-512",
    iterations: 210000,
  } as const;

  /** 新书签。PBKDF2 出 72 字节，再归约成 66 字节 P-521 私钥。 */
  const KDF_V3 = {
    ver: "3.0",
    hash: "SHA-512",
    iterations: 210000,
  } as const;

  interface InputData {
    prefix: string;
    pubkey: string;
    toEmail: string;
    emailSubject: string;
    salt?: string;
    ver?: string;
    kdfHash?: string;
    kdfIterations?: number;
    type?: 'phrase' | 'pubkey';
    /** 升级前的 X25519 公钥。只在还没封进 legacy.pubEnc 时出现。点号前缀的旧数据用它。 */
    legacyPub?: string;
    /** 转换后的旧公钥密文和旧 D1 索引。全新书签没有这一层。 */
    legacy?: LegacyBookmark;
    /** 旧写法，只读。新转换写到 legacy。 */
    legacyPubEnc?: string;
    d1Key?: string;
    d1Secret?: string;
    /** 旧书签里可能残留的文件夹名。只作为改名来源，新书签不再写入。 */
    driveFolder?: string;
    driveFrom?: string;
  }
  let G_Input: InputData | undefined;
  let currentSalt: string | undefined;

  function openUrl(url: string) {
    if (/Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent)) {
      location.href = url;
    } else {
      window.open(url, "_blank");
    }
  }
  let currentKdf: { ver: string; hash: string; iterations: number } | undefined;

  // 使用完整版 ec，支持所有格式
  let ec = await ECC.initEC();

  // 同步两个短语输入框的内容
  function syncKeyphraseInputs() {
    const keyphraseBookmark = document.getElementById("keyphraseBookmark") as HTMLInputElement;
    const keyphrase = document.getElementById("keyphrase") as HTMLInputElement;
    if (!keyphraseBookmark || !keyphrase) return;

    let isSyncing = false;

    const syncFromBookmark = () => {
      if (isSyncing) return;
      isSyncing = true;
      keyphrase.value = keyphraseBookmark.value;
      isSyncing = false;
    };

    const syncFromKeyphrase = () => {
      if (isSyncing) return;
      isSyncing = true;
      keyphraseBookmark.value = keyphrase.value;
      isSyncing = false;
    };

    keyphraseBookmark.addEventListener("input", syncFromBookmark);
    keyphrase.addEventListener("input", syncFromKeyphrase);
  }

  // 确保 DOM 加载完成后再绑定同步事件
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", syncKeyphraseInputs);
  } else {
    syncKeyphraseInputs();
  }

  function getPirvateKey() {
    let input = document.getElementById("private") as HTMLInputElement;
    if (!input) return '';
    const raw = input.getAttribute('data-raw');
    return (raw || input.value).trim();
  }
  function getPublicKey() {
    let input = document.getElementById("public") as HTMLInputElement;
    return input?.value.trim();
  }

  function setPirvateKey(str: string) {
    let input = document.getElementById("private") as HTMLInputElement;
    input.value = str;
    input.removeAttribute('data-raw');
    input.dispatchEvent(new Event('blur'));
  }
  function setPublicKey(str: string) {
    let input = document.getElementById("public") as HTMLInputElement;
    input.value = str;
  }

  let derivedP521 = "";
  let legacyUnlocked = "";

  function isP521Pub(b64: string): boolean {
    try {
      const b = ec.base64Decode(b64);
      return b.length === 133 && b[0] === 0x04;
    } catch {
      return false;
    }
  }
  /** 旧点号数据用的身份。新的冒号数据用 salt，不走这里。 */
  function cloudIdentity(): string {
    if (legacyUnlocked) return legacyUnlocked;
    if (G_Input?.legacyPub) return G_Input.legacyPub;
    const pub = G_Input?.pubkey || "";
    return isX25519Pub(pub) ? pub : "";
  }
  async function unlockLegacy(privB64: string): Promise<void> {
    const enc = legacyRecord(G_Input).pubEnc;
    const salt = G_Input?.salt;
    if (!enc || !salt || !privB64) return;
    const old = await openLegacyPub(ec.base64Decode(privB64), salt, enc);
    const kp = await ec.generateNewKeyPair(privB64);
    if (kp.publicX25519 !== old) throw new Error(messages.errPubkeyMismatchPrivkey);
    legacyUnlocked = old;
  }
  function bookmarkNeedsSeal(): boolean {
    const old = G_Input;
    if (!old?.pubkey || !old.salt) return false;
    if (isX25519Pub(old.pubkey)) return true;
    return !!old.legacyPub && !legacyRecord(old).pubEnc;
  }
  async function resolveEncryptPub(): Promise<string> {
    const field = getPublicKey();
    if (field && isP521Pub(field)) return field;
    const legacyField = !field || (G_Input?.pubkey && field === G_Input.pubkey && !isP521Pub(field));
    if (derivedP521 && legacyField) return derivedP521;
    const priv = getPirvateKey();
    if (priv && field && !isP521Pub(field)) {
      const kp = await ec.generateNewKeyPair(priv);
      if (kp.publicX25519 !== field) throw messages.errPubkeyMismatchPrivkey;
      derivedP521 = kp.public;
      return kp.public;
    }
    throw messages.errNeedP521Phrase;
  }
  function acceptKeypair(kp: { private: string; public: string; publicX25519: string }) {
    if (G_Input?.pubkey && !ec.bookmarkMatches(kp, G_Input.pubkey)) return false;
    setPirvateKey(kp.private);
    derivedP521 = kp.public;
    if (!G_Input?.pubkey || isP521Pub(G_Input.pubkey)) setPublicKey(kp.public);
    void unlockLegacy(kp.private).catch((e) => {
      setErrMsg(typeof e === "string" ? e : (e as Error).message || String(e));
    });
    return true;
  }

  function setPlainText(str: string) {
    let input = document.getElementById("plaintext") as HTMLTextAreaElement;
    return (input.value = str);
  }

  function setCipherText(str: string) {
    let input = document.getElementById("ciphertext") as HTMLTextAreaElement;
    return (input.value = str);
  }

  function getCipherText() {
    let input = document.getElementById("ciphertext") as HTMLTextAreaElement;
    return input.value;
  }

  function getPlainText() {
    let input = document.getElementById("plaintext") as HTMLTextAreaElement;
    return input?.value;
  }

  function setErrMsg(str: string) {
    console.log(str);
    alert(str);
  }

  async function encryptClick() {
    if (await interceptOldBookmarkEncrypt()) return false;
    let text = getPlainText();
    if (!text) {
      setErrMsg(messages.errEmptyPlain);
      return false;
    }
    let p: string;
    try {
      p = await resolveEncryptPub();
    } catch (error) {
      setErrMsg(typeof error === "string" ? error : (error as Error).message || String(error));
      return false;
    }
    try {
      let te = new TextEncoder();
      let enc = await ec.encrypt(p, te.encode(text));
      setCipherText(ec.base64Encode(enc, 0));
      return true;
    } catch (error) {
      setErrMsg(error as string);
      console.log(error);
      return false;
    }
  }
  const elEncrypt = document.getElementById("encrypt");
  if (elEncrypt) elEncrypt.onclick = async () => { await encryptClick(); };

  const elDecrypt = document.getElementById("decrypt");
  if (elDecrypt) elDecrypt.onclick = async () => {
    let p = getPirvateKey();

    let fileInput = document.getElementById("cipherfile") as HTMLInputElement;
    let file = fileInput.files?.item(0);
    if (file) {
      try {
        let reader = new FileReader();
        reader.readAsArrayBuffer(file);
        reader.onload = async () => {
          try {
            let aaa = new Uint8Array(reader.result as ArrayBuffer);
            let dec = await ec.decrypt(p, aaa);
            let te = new TextDecoder();
            setPlainText(te.decode(dec));
          } catch (error) {
            setErrMsg(error as string);
            console.log(error);
          }
        };
      } catch (error) {
        setErrMsg(error as string);
        console.log(error);
      }

      return;
    }

    let base64 = getCipherText().trim();
    if (!base64) {
      setErrMsg(messages.errEmptyCipher);
      return;
    }
    try {
      // N. 用旧公钥，N: 用书签盐。内层仍是 ECDH。
      if (wrapUsesSalt(base64) || base64.startsWith('N.')) {
        const salt = G_Input?.salt;
        if (p) {
          try { await unlockLegacy(p); } catch (e) {
            setErrMsg(typeof e === "string" ? e : (e as Error).message || String(e));
            return;
          }
        }
        let identity = "";
        try {
          identity = layerIdentity(base64, salt || "", cloudIdentity() || undefined);
        } catch {
          identity = "";
        }
        console.log('=== N. format debug ===');
        console.log('identity:', identity?.substring(0, 20) + '...');
        console.log('salt:', salt?.substring(0, 20) + '...');
        if (!identity || !salt) {
          setErrMsg(messages.errDecryptNFormat);
          return;
        }

        try {
          // 先用 AES-GCM 解密
          const contentKey = await generateContentKey(identity, salt);
          const nBase64 = base64.slice(2);
          console.log('nBase64 length:', nBase64.length);
          console.log('nBase64 first 100:', nBase64.substring(0, 100));
          const encryptedData = ec.base64Decode(nBase64);
          console.log('encryptedData length:', encryptedData.length);
          console.log('encryptedData first 20:', Array.from(encryptedData.slice(0, 20)));

          // AES-GCM 解密
          const iv = encryptedData.slice(0, 12);
          const ciphertext = encryptedData.slice(12);
          console.log('iv length:', iv.length);
          console.log('ciphertext length:', ciphertext.length);
          console.log('ciphertext last 16 (tag):', Array.from(ciphertext.slice(-16)));

          const decryptedBuffer = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv },
            contentKey,
            ciphertext
          );
          console.log('decryptedBuffer type:', typeof decryptedBuffer);
          console.log('decryptedBuffer byteLength:', (decryptedBuffer as ArrayBuffer).byteLength);

          const decryptedCipher = new Uint8Array(decryptedBuffer);
          console.log('decryptedCipher length:', decryptedCipher.length);
          console.log('decryptedCipher first 20:', Array.from(decryptedCipher.slice(0, 20)));
          console.log('decryptedCipher byte0:', decryptedCipher[0]);

          // 直接用解密后的字节传给 ec.decrypt
          let dec = await ec.decrypt(p, decryptedCipher);
          let te = new TextDecoder();
          setPlainText(te.decode(dec));
        } catch (e) {
          console.error('N. format decrypt error:', e);
          setErrMsg(messages.errDecryptNFailed + ": " + e);
        }
      } else {
        // 普通密文解密
        const detected = detectBase64Type(base64)
        let urlsafe: 0 | 1
        if (detected !== null) {
          urlsafe = detected === 'urlsafe' ? 1 : 0
        } else {
          const chosen = await showBase64TypeModal()
          urlsafe = chosen === 'urlsafe' ? 1 : 0
        }
        let arr = ec.base64Decode(base64, urlsafe);
        let dec = await ec.decrypt(p, arr);
        let te = new TextDecoder();
        setPlainText(te.decode(dec));
      }
    } catch (error) {
      setErrMsg(error as string);
      console.log(error);
    }
  };

  const elGenpubkey = document.getElementById("genpubkey");
  if (elGenpubkey) elGenpubkey.onclick = async () => {
    let seckey = getPirvateKey();
    console.log(seckey);
    if (!seckey) {
      setErrMsg(messages.errEmptyPrivkey);
      return;
    }
    try {
      let kp = await ec.generateNewKeyPair(seckey);

      if (!acceptKeypair(kp)) {
        setErrMsg(messages.errPubkeyMismatchPrivkey);
        return;
      }
    } catch (error: any) {
      setErrMsg(error.toString());
    }
  };

  function generateRandomSalt(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(33));
    return ec.base64Encode(bytes);
  }

  function resolveSalt(): string {
    if (G_Input?.salt) {
      return G_Input.salt;
    }
    if (G_Input) {
      return FIXED_SALT;
    }
    // 没有从书签带入 salt 的情况下，只在页面生命周期内生成一次并复用，
    // 避免用户多次点击"根据短语生成"导致每次派生结果不同。
    if (currentSalt) return currentSalt;
    currentSalt = generateRandomSalt();
    return currentSalt;
  }

  function kdfFromInput(
    input?: InputData
  ): { ver: string; hash: string; iterations: number } | undefined {
    if (!input) return undefined;
    if (input.kdfHash && input.kdfIterations) {
      return {
        ver: input.ver ?? KDF_V1.ver,
        hash: input.kdfHash,
        iterations: input.kdfIterations,
      };
    }
    if (input.ver === KDF_V3.ver) return { ...KDF_V3 };
    if (input.ver === KDF_V2.ver) return { ...KDF_V2 };
    if (input.ver === KDF_V1.ver) return { ...KDF_V1 };
    return undefined;
  }

  function resolveKdfParams(): { ver: string; hash: string; iterations: number } {
    const fromBookmark = kdfFromInput(G_Input);
    if (fromBookmark) return fromBookmark;
    if (!G_Input) return { ...KDF_V3 };
    return { ...KDF_V1 };
  }

  function resolveKdfForBookmark(): { ver: string; hash: string; iterations: number } {
    const fromBookmark = kdfFromInput(G_Input);
    if (fromBookmark) return fromBookmark;
    if (G_Input) return { ...KDF_V1 };
    if (currentKdf) return { ...currentKdf };
    return { ...KDF_V3 };
  }

  function getAvailableSalt(): string | undefined {
    return G_Input?.salt ?? currentSalt;
  }

  function showSaltInfo(salt: string) {
    currentSalt = salt;
    const row = document.getElementById("saltRow");
    const el = document.getElementById("salt");
    if (!row || !el) return;
    el.textContent = salt;
    row.style.display = "flex";

    const hint = document.getElementById("saltSaveHint");
    if (hint) {
      hint.style.display = G_Input ? "none" : "block";
    }
  }

  async function pbkdf2(
    phrase: string,
    saltStr?: string,
    kdf?: { ver?: string; hash: string; iterations: number }
  ) {
    var substl = crypto.subtle;

    let keyRaw = new TextEncoder().encode(phrase);

    let key = await substl.importKey("raw", keyRaw, "PBKDF2", false, [
      "deriveBits",
    ]);
    let salt = saltStr ?? FIXED_SALT;
    let iterations = kdf?.iterations ?? KDF_V1.iterations;
    let hash = kdf?.hash ?? KDF_V1.hash;

    let pbkdf2 = {
      name: "PBKDF2",
      hash,
      iterations,
      salt: new TextEncoder().encode(salt),
    };
    const bits = kdf?.ver === KDF_V3.ver ? 576 : 256;
    let af = await substl.deriveBits(pbkdf2, key, bits);
    let arrPri = new Uint8Array(af);

    console.log(ec.base64Encode(arrPri));

    if (arrPri.length === 72) return ec.keyPairFromSeed(arrPri);
    let bf64 = ec.base64Encode(arrPri);
    return ec.generateNewKeyPair(bf64);
  }

  const elGenkey = document.getElementById("genkeyfrompharse");
  if (elGenkey) elGenkey.onclick = async () => {
    let input = document.getElementById("keyphrase") as HTMLInputElement;
    let phrase = input?.value.trim();
    if (!phrase) {
      setErrMsg(messages.errEmptyPhrase);
      return;
    }

    const salt = resolveSalt();
    if (G_Input?.prefix && !G_Input.salt) {
      phrase = `${G_Input.prefix}${phrase}`;
    }

    const kdf = resolveKdfParams();
    currentKdf = kdf;
    let kp = await pbkdf2(phrase, salt, { ver: kdf.ver, hash: kdf.hash, iterations: kdf.iterations });

    if (!acceptKeypair(kp)) {
      setErrMsg(messages.errPubkeyMismatchPhrase);
      return;
    }
    showSaltInfo(salt);
  };

  const elDownloadPlain = document.getElementById("downloadPlain");
  if (elDownloadPlain) elDownloadPlain.onclick = async () => {
    let s = getPlainText();
    if (!s) {
      setErrMsg(messages.errEmptyFile);
      return;
    }
    let te = new TextEncoder();
    let blob = new Blob([te.encode(s)]);
    const fileName = `dec_${filename()}.txt`;
    const link = document.createElement("a");
    link.href = window.URL.createObjectURL(blob);
    link.download = fileName;
    link.click();
    window.URL.revokeObjectURL(link.href);
  };

  function beijingtime() {
    return (
      new Date(Date.now() + 8 * 3600000)
        .toISOString()
        .replace("T", " ")
        .replace("Z", "") + " +0800"
    );
  }

  function filename() {
    return beijingtime().replace(/:/g, "_").substring(0, 19);
  }

  const elDownloadCipher = document.getElementById("downloadCipher");
  if (elDownloadCipher) elDownloadCipher.onclick = async () => {
    let s = getCipherText().trim();
    if (!s) {
      setErrMsg(messages.errEmptyFile);
      return;
    }
    let cipher = ec.base64Decode(s);
    let blob = new Blob([cipher]);
    const fileName = `enc_${filename()}.txt.ec`;
    const link = document.createElement("a");
    link.href = window.URL.createObjectURL(blob);
    link.download = fileName;
    link.click();
    window.URL.revokeObjectURL(link.href);
  };

  const elClearfile = document.getElementById("clearfile");
  if (elClearfile) elClearfile.onclick = async () => {
    let obj = document.getElementById("clearfileform") as HTMLFormElement;
    obj.reset();
  };
  const elSendemail2 = document.getElementById("sendemail2");
  if (elSendemail2) elSendemail2.onclick = async () => {
    let cipher = getCipherText().trim();
    if (!cipher) {
      let t = await encryptClick();
      if (!t) {
        return;
      }
      cipher = getCipherText().trim();
      if (!cipher) {
        return;
      }
    }

    let checkbox = document.getElementById('newline') as  HTMLInputElement;
    let newLine =   checkbox.checked ?  "          <br><br>        ": "\n";

    let log = console.log;
    log('newLine ' + newLine + "--")



    let msg = `
${G_Input?.prefix || ""} ${newLine}
${messages.emailBackupTime}:${beijingtime()} ${newLine}

${messages.emailPubkey}:${getPublicKey()}    ${newLine}

${messages.emailWebUrl}:     ${newLine}
   ${location.href}         ${newLine}
${messages.emailDataBase64}:


   `;
    let mailto = `mailto:${G_Input.toEmail}?subject=${encodeURIComponent(
      G_Input.emailSubject || messages.emailSubjectDefault
    )}&body=${encodeURIComponent(msg)}`;
    console.log(mailto);
    window.open(mailto, "target", "");
  };
  const elSendemail = document.getElementById("sendemail");
  if (elSendemail) elSendemail.onclick = async () => {
    let cipher = getCipherText().trim();
    if (!cipher) {
      let t = await encryptClick();
      if (!t) {
        return;
      }
      cipher = getCipherText().trim();
      if (!cipher) {
        return;
      }
    }

    let checkbox = document.getElementById('newline') as  HTMLInputElement;
    let newLine =   checkbox.checked ?  "          <br><br>        ": "\n";
    let log = console.log;
    log('newLine ' + newLine + "--")


    let msg = `
${G_Input?.prefix || ""}  ${newLine}
${messages.emailBackupTime}:${beijingtime()} ${newLine}

${messages.emailPubkey}:${getPublicKey()} ${newLine}

${messages.emailWebUrl}: ${newLine}
${location.href}  ${newLine}

${messages.emailDataBase64}: ${newLine}

   ${cipher}



   `;
    let mailto = `mailto:${G_Input.toEmail}?subject=${encodeURIComponent(
      G_Input.emailSubject || messages.emailSubjectDefault
    )}&body=${encodeURIComponent(msg)}`;
    console.log('mailto',mailto);
    window.open(mailto, "target", "");
  };

  async function generateKeySecret(pubkey: string, salt: string): Promise<{ key: string; secret: string }> {
    const encoder = new TextEncoder();
    const prkKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(pubkey),
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"]
    );
    const prk = await crypto.subtle.sign("HMAC", prkKey, encoder.encode(salt));
    const keyKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(prk),
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"]
    );
    const keyBuffer = await crypto.subtle.sign("HMAC", keyKey, encoder.encode("cloudflare-d1-access"));
    const key = ec.base64Encode(new Uint8Array(keyBuffer).slice(0, 33), 1);
    const secBuffer = await crypto.subtle.sign("HMAC", keyKey, encoder.encode("cloudflare-d1-secret"));
    const secret = ec.base64Encode(new Uint8Array(secBuffer).slice(0, 33), 1);
    return { key, secret };
  }

  async function generateKey(pubkey: string, salt: string): Promise<string> {
    return (await generateKeySecret(pubkey, salt)).key;
  }

  // HMAC-SHA512 两层派生，截取前32字节（用于内容加密）
  async function generateContentKey(pubkey: string, salt: string): Promise<CryptoKey> {
    const encoder = new TextEncoder();

    // PRK = hmac_sha512(pubkey, salt)
    const prkKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(pubkey),
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"]
    );
    const prk = await crypto.subtle.sign("HMAC", prkKey, encoder.encode(salt));

    // KEY = hmac_sha512(PRK, "d1_content") 截取前32字节
    const keyKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(prk),
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"]
    );
    const keyBuffer = await crypto.subtle.sign("HMAC", keyKey, encoder.encode("d1_content"));
    const keyArray = new Uint8Array(keyBuffer).slice(0, 32);

    // 导入为 AES-GCM256 密钥
    return crypto.subtle.importKey(
      "raw",
      keyArray,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // AES-GCM256 加密
  async function aesGcmEncrypt(data: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      data
    );
    // 前12字节是 IV，后面是密文
    const result = new Uint8Array(iv.length + encrypted.byteLength);
    result.set(iv, 0);
    result.set(new Uint8Array(encrypted), iv.length);
    return result;
  }

  // AES-GCM256 解密
  async function aesGcmDecrypt(data: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
    const iv = data.slice(0, 12);
    const ciphertext = data.slice(12);
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ciphertext
    );
  }

  // 保存到 CloudFlare
  const elSaveD1 = document.getElementById("saveToCloudflare");
  if (elSaveD1) elSaveD1.onclick = async () => {
    if (!G_Input?.pubkey || !G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    // 从明文重新加密，确保使用最新内容
    const t = await encryptClick();
    if (!t) return;
    const cipher = getCipherText().trim();
    if (!cipher) return;

    const salt = G_Input.salt;
    const key = encodeURIComponent(await generateKey(salt, salt));
    const emailSubjectEle = document.getElementById("emailsubject") as HTMLInputElement;
    const subject = emailSubjectEle.value.trim() || messages.emailSubjectDefault;

    // 对密文进行二次加密。新记录的身份是 salt。
    const contentKey = await generateContentKey(salt, salt);
    const cipherBytes = ec.base64Decode(cipher, 0);
    const encryptedCipher = await aesGcmEncrypt(cipherBytes, contentKey);
    const e2 = ec.base64Encode(encryptedCipher, 0, 2); // firstLineLess=2 for "N:" prefix alignment
    const finalTxt = 'N:' + e2;

    let content = finalTxt;

    const note = encodeURIComponent(subject);
    const encodedContent = encodeURIComponent(content);
    console.log('encodedContent',encodedContent);

    // phash = HMAC_sha512(plainTxt, "phash" + salt).slice(0, 32)
    // 目的：防止重复提交（相同盐+相同明文 → 相同 phash），服务器据此去重
    // 注意：不作为完整性校验——content 是明文出现在 URL 中，phash 无法防止篡改
    const plainTxt = getPlainText();
    const encoder = new TextEncoder();
    const phashKeyData = encoder.encode("phash" + salt);
    const phashKey = await crypto.subtle.importKey(
      "raw",
      phashKeyData,
      { name: "HMAC", hash: "SHA-512" },
      false,
      ["sign"]
    );
    const phashBuffer = await crypto.subtle.sign("HMAC", phashKey, encoder.encode(plainTxt));
    const phashArray = new Uint8Array(phashBuffer).slice(0, 32);
    const phash = encodeURIComponent(ec.base64Encode(phashArray, 1));

    const url = `https://msgbrd.vercel.app/#key=${key}&note=${note}&phash=${phash}&content=${encodedContent}`;
    openUrl(url);
  };

  // 从 CloudFlare 恢复
  const elRestoreD1 = document.getElementById("restoreFromCloudflare");
  if (elRestoreD1) elRestoreD1.onclick = async () => {
    if (!G_Input?.pubkey || !G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    const salt = G_Input.salt;
    const key = encodeURIComponent(await generateKey(salt, salt));
    const url = `https://msgbrd.vercel.app/list#key=${key}`;
    openUrl(url);
  };

  let webPrivate = "yNmVrcoS5D4xMTvjAPSkZe57HZqPZoIUxznm+SqWKFo=";
  let webP521Private = "eCMdxvFCqvyE1yECRhovT5OETEGcNxJuc11PXVaSKnc=";
  let webP521Public = "BACz50eLsmuvXvLNtLavMmgXm4vrY0jS7mvzrBIv7ilTSfD1R062npjjOu2PMXuFNtXfGCos1du2ldHGA/8keOLuhgHT3HWG5lYx9hEOx2Ut9iTQqBc7asajtSPqiDYqXPRWxnXHlXkXcMb8R+tdN0MnJ2pRqqQdfQnSolHpdC+FC5gb9A==";

  async function sealBookmark(data: InputData, upgraded = false): Promise<string> {
    const arr = new TextEncoder().encode(JSON.stringify(data));
    const dataBuff = await ec.encrypt(webP521Public, arr);
    const b64 = ec.base64Encode(dataBuff, 1).replace(/[\r\n]/g, '');
    const flag = upgraded ? '&upgraded=1' : '';
    const bookmark = `${location.origin}${location.pathname}?t=${new Date().toISOString()}${flag}#&data2=${encodeURIComponent(b64)}`;
    console.log('网页地址:', bookmark);
    return bookmark;
  }

  function mountNotice(text: string, background: string, color: string, border: string) {
    if (document.getElementById('upgradeBookmark')) return;
    const box = document.createElement('div');
    box.id = 'upgradeBookmark';
    box.style.cssText = `margin:0 0 1rem;padding:0.75rem 1rem;background:${background};border:1px solid ${border};border-radius:8px;color:${color};`;
    box.textContent = text;
    const contain = document.querySelector('.contain');
    const h1 = contain?.querySelector('h1');
    if (contain && h1) contain.insertBefore(box, h1.nextSibling);
    else contain?.prepend(box);
    return box;
  }

  function consumeUpgradeNotice() {
    const q = new URLSearchParams(location.search);
    if (q.get('upgraded') !== '1') return;
    q.delete('upgraded');
    const search = q.toString();
    history.replaceState(null, '', `${location.pathname}${search ? '?' + search : ''}${location.hash}`);
    mountNotice(messages.upgradeDone, '#e8f5e9', '#1b5e20', '#45b787');
  }

  function failUpgrade(msg: string): never {
    throw new Error(msg);
  }

  async function upgradeLegacyBookmark(btn?: HTMLButtonElement) {
    if (!bookmarkNeedsSeal() || btn?.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const old = G_Input!;
      const oldPub = old.legacyPub || old.pubkey;
      if (!old.salt || !isX25519Pub(oldPub)) return;
      const phrase = (document.getElementById('keyphrase') as HTMLInputElement)?.value.trim()
        || (document.getElementById('keyphraseBookmark') as HTMLInputElement)?.value.trim()
        || '';
      const priv = getPirvateKey();
      if (!phrase && !priv) failUpgrade(messages.errEmptyPhrase);
      try {
        await beginDriveAuth();
      } catch (error) {
        const msg = (error as Error).message || '';
        failUpgrade(/authorization|授权/i.test(msg) ? messages.gdriveAuthFailed : msg);
      }
      let kp;
      if (phrase) {
        const kdf = resolveKdfParams();
        kp = await pbkdf2(phrase, resolveSalt(), { ver: kdf.ver, hash: kdf.hash, iterations: kdf.iterations });
      } else {
        kp = await ec.generateNewKeyPair(priv);
      }
      if (!ec.bookmarkMatches(kp, old.pubkey) || kp.publicX25519 !== oldPub) {
        failUpgrade(phrase ? messages.errPubkeyMismatchPhrase : messages.errPubkeyMismatchPrivkey);
      }
      await renameOntoSaltFolder(old, (from, to) => renameLegacyDriveFolders(from, to), oldPub);
      const pubEnc = await sealLegacyPub(ec.base64Decode(kp.private), old.salt, oldPub);
      const { key: d1Key, secret: d1Secret } = await generateKeySecret(oldPub, old.salt);
      const {
        legacyPub: _legacy,
        private: _priv,
        driveFolder: _driveFolder,
        driveFrom: _driveFrom,
        legacyPubEnc: _pubEnc,
        d1Key: _d1Key,
        d1Secret: _d1Secret,
        legacy: _oldLegacy,
        ...rest
      } = old as InputData & { private?: string };
      const next: InputData = {
        ...rest,
        pubkey: kp.public,
        legacy: { pubEnc, d1Key, d1Secret },
      };
      location.replace(await sealBookmark(next, true));
    } catch (error) {
      const msg = typeof error === 'string' ? error : (error as Error).message || String(error);
      if (!document.getElementById('upgradeDriveStatus')) setErrMsg(msg);
      throw error instanceof Error ? error : new Error(msg);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /** 旧书签不能直接加密。返回 true 表示已提示或正在更新书签链接。 */
  async function interceptOldBookmarkEncrypt(): Promise<boolean> {
    if (!G_Input?.pubkey || !isX25519Pub(G_Input.pubkey)) return false;
    if (!G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return true;
    }
    const phrase = (document.getElementById('keyphrase') as HTMLInputElement)?.value.trim()
      || (document.getElementById('keyphraseBookmark') as HTMLInputElement)?.value.trim()
      || '';
    if (!phrase && !getPirvateKey()) {
      showLegacyUpgrade();
      return true;
    }
    try {
      beginDriveAuth();
      await upgradeLegacyBookmark();
    } catch { /* 弹框或 alert 已提示 */ }
    return true;
  }

  function showLegacyUpgrade() {
    if (!bookmarkNeedsSeal()) return;
    const keySection = document.getElementById('keySection');
    if (keySection) keySection.style.display = '';
    const fromKey = !!getPirvateKey();
    showSwitchBookmarkDialog({
      title: messages.upgradeDialogTitle,
      reason: messages.upgradeDialogReason,
      body: fromKey ? messages.upgradeDialogBodyKey : messages.upgradeDialogBody,
      action: messages.upgradeDialogAction,
      later: messages.upgradeDialogLater,
      phraseLabel: messages.upgradeDialogPhrase,
      emptyPhrase: messages.errEmptyPhrase,
      working: messages.upgradeDialogWorking,
      needPhrase: !fromKey,
      prepare: () => { beginDriveAuth(); },
      onSwitch: async (phrase) => {
        const keyphrase = document.getElementById('keyphrase') as HTMLInputElement | null;
        const bookmarkPhrase = document.getElementById('keyphraseBookmark') as HTMLInputElement | null;
        if (keyphrase && phrase) keyphrase.value = phrase;
        if (bookmarkPhrase && phrase) bookmarkPhrase.value = phrase;
        await upgradeLegacyBookmark();
      },
      onLater: () => showUpgradeReminder(messages.upgradeDialogReason + ' ' + messages.upgradeDialogBody, messages.upgradeDialogAction, () => showLegacyUpgrade()),
    });
  }

  async function decryptSiteBlob(data: Uint8Array): Promise<Uint8Array> {
    if (data.length < 8) throw "data too short";
    const pubLen = data[6] | (data[7] << 8);
    return ec.decrypt(pubLen === 133 ? webP521Private : webPrivate, data);
  }

  async function genbookmark(
    pubkey: string,
    toEmail: string,
    prefix: string,
    emailSubject?: string,
    salt?: string,
    options?: {
      phraseHint?: boolean;
      kdf?: { ver: string; hash: string; iterations: number };
      type?: 'phrase' | 'pubkey';
    }
  ) {
    let s: InputData = { prefix, pubkey, toEmail, emailSubject };
    if (salt) {
      s.salt = salt;
    }
    if (options?.kdf) {
      s.ver = options.kdf.ver;
      s.kdfHash = options.kdf.hash;
      s.kdfIterations = options.kdf.iterations;
    }
    if (options?.type) {
      s.type = options.type;
    }

    let bookmark = await sealBookmark(s);

    let a = document.createElement("a");
    a.innerText = bookmark;
    a.href = bookmark;

    let holder = document.getElementById("bookmark");
    holder?.replaceChildren(a);

    if (options?.phraseHint) {
      const hint = document.createElement("p");
      hint.className = "bookmark-hint";
      hint.textContent = messages.bookmarkHint;
      holder?.appendChild(hint);
    }

    // 填充书签信息卡片
    const bmPubkey = document.getElementById("bmPubkey");
    const bmEmail = document.getElementById("bmEmail");
    const bmSubject = document.getElementById("bmSubject");
    const bmPrefix = document.getElementById("bmPrefix");
    const bmSalt = document.getElementById("bmSalt");
    const bmSaltRow = document.getElementById("bmSaltRow");
    const bookmarkInfo = document.getElementById("bookmarkInfo");
    if (bmPubkey) bmPubkey.textContent = pubkey;
    if (bmEmail) bmEmail.textContent = toEmail;
    if (bmSubject) bmSubject.textContent = emailSubject || "";
    if (bmPrefix) bmPrefix.textContent = prefix;
    if (bmSalt && salt) {
      bmSalt.textContent = salt;
      bmSaltRow!.style.display = "flex";
    }
    if (bookmarkInfo) bookmarkInfo.style.display = "block";
  }

  const elGenbookmark2 = document.getElementById("genbookmark2");
  if (elGenbookmark2) elGenbookmark2.onclick = async () => {
    let input = document.getElementById("keyphrase") as HTMLInputElement;
    let phrase = input?.value.trim();
    if (!phrase) {
      setErrMsg(messages.errEmptyPhrase);
      return;
    }

    let prefixE = document.getElementById("prefix") as HTMLInputElement;
    let prefix = prefixE.value.trim();

    const saltStr = generateRandomSalt();
    let pubkey = (
      await pbkdf2(phrase, saltStr, { ...KDF_V3 })
    ).public;

    let emailEle = document.getElementById("email") as HTMLInputElement;
    let toEmail = emailEle.value.trim();

    let emailSubjectEle = document.getElementById(
      "emailsubject"
    ) as HTMLInputElement;
    let subject = emailSubjectEle.value.trim();

    await genbookmark(pubkey, toEmail, prefix, subject, saltStr, {
      kdf: { ...KDF_V3 },
      type: 'phrase',
    });
    showSaltInfo(saltStr);
  };

  let btime = document.getElementById("build") as HTMLElement;
  btime.innerText = "Package:" + __BUILD_MOD__ + "\n " + __BUILD_TIME__;

  (async function initDefaultValues() {
    consumeUpgradeNotice();

    console.log(location.hash);
    let search = new URLSearchParams(location.hash);

    let data = search.get("data") as string;
    let data2 = search.get("data2") as string;

    // Use data2 if available, otherwise use data
    if (data2) {
      data = data2
    }

    if (!data) {
      return; // No data to process
    }



    let plainBf = await decryptSiteBlob(ec.base64Decode(data, data2 ? 1 : 0));
    let plain = new TextDecoder().decode(plainBf);


    let jsonObj = JSON.parse(plain) as InputData;

    if (jsonObj) {
      G_Input = jsonObj;
      let inputDataElement = document.getElementById("inputData")!;
      inputDataElement.style.display = 'block'
      const displayData = { ...G_Input, legacy: G_Input.legacy ? { ...G_Input.legacy } : undefined };
      const mask = (k: string) => k.length <= 6 ? k : k.slice(0, 3) + "*".repeat(Math.min(k.length - 6, 5)) + k.slice(-3);
      if (displayData.legacy?.pubEnc) displayData.legacy.pubEnc = mask(displayData.legacy.pubEnc);
      if (displayData.legacy?.d1Key) displayData.legacy.d1Key = mask(displayData.legacy.d1Key);
      if (displayData.legacy?.d1Secret) displayData.legacy.d1Secret = mask(displayData.legacy.d1Secret);
      if (displayData.legacyPubEnc) displayData.legacyPubEnc = mask(displayData.legacyPubEnc);
      if (displayData.d1Key) displayData.d1Key = mask(displayData.d1Key);
      if (displayData.d1Secret) displayData.d1Secret = mask(displayData.d1Secret);
      inputDataElement.innerText = `${messages.inputDataLabel}:\n ${JSON.stringify(
        displayData,
        null,
        "\t"
      )}`;
      setPublicKey(jsonObj.pubkey);
      const kdf = kdfFromInput(jsonObj);
      if (kdf) {
        currentKdf = kdf;
      }
      if (jsonObj.salt) {
        showSaltInfo(jsonObj.salt);
      }
      if (bookmarkNeedsSeal()) showLegacyUpgrade();
    } else {
    }
  })();

  }

  return { init };
})();
App.init();

(function initSquircle() {
  function applySquircle() {
    Squircle.applyAll('.btn', 30, 5);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', applySquircle);
  } else {
    applySquircle();
  }
})();


