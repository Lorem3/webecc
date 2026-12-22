import { jsMessages as messages } from '@i18n/js-messages';
import { sealLegacyPub, openLegacyPub, driveFolderName, renameOntoSaltFolder, isX25519Pub, layerIdentity, legacyRecord, wrapUsesSalt, type LegacyBookmark } from '../common/identity';
import { showSwitchBookmarkDialog, showUpgradeReminder } from '../common/upgrade-dialog';
import { beginDriveAuth, renameLegacyDriveFolders } from './gdrive';
import { collectFromDataTransfer, collectFromFileList, FolderFile } from './folder';

// --- Constants ---

export const KDF_V2 = {
  ver: "2.0",
  hash: "SHA-512",
  iterations: 210000,
} as const;

/** 新书签。PBKDF2 出 72 字节，再归约成 66 字节 P-521 私钥。 */
export const KDF_V3 = {
  ver: "3.0",
  hash: "SHA-512",
  iterations: 210000,
} as const;

export const WEB_PRIVATE = "yNmVrcoS5D4xMTvjAPSkZe57HZqPZoIUxznm+SqWKFo=";
/** 旧 #data= 书签的 X25519 公钥。新书签改用 WEB_P521_PUBLIC。解密旧链接仍用 WEB_PRIVATE。 */
export const WEB_PUBLIC = "dTj41nmwoLcguLpM9AntyKgg67xx6K4UAxc27CLIcFw=";
export const WEB_P521_PRIVATE = "eCMdxvFCqvyE1yECRhovT5OETEGcNxJuc11PXVaSKnc=";
export const WEB_P521_PUBLIC = "BACz50eLsmuvXvLNtLavMmgXm4vrY0jS7mvzrBIv7ilTSfD1R062npjjOu2PMXuFNtXfGCos1du2ldHGA/8keOLuhgHT3HWG5lYx9hEOx2Ut9iTQqBc7asajtSPqiDYqXPRWxnXHlXkXcMb8R+tdN0MnJ2pRqqQdfQnSolHpdC+FC5gb9A==";

// --- D1 init 标记（本地缓存，避免重复 /init） ---

const D1_API_BASE = 'https://msgbrd.vercel.app';
const D1_INIT_MARK_KEY = 'd1InitedKeys';

function isD1KeyInited(key: string): boolean {
  try {
    const map = JSON.parse(localStorage.getItem(D1_INIT_MARK_KEY) || '{}');
    return !!map[key];
  } catch {
    return false;
  }
}

function markD1KeyInited(key: string): void {
  try {
    const map = JSON.parse(localStorage.getItem(D1_INIT_MARK_KEY) || '{}');
    map[key] = true;
    localStorage.setItem(D1_INIT_MARK_KEY, JSON.stringify(map));
  } catch { /* ignore */ }
}

// 非阻塞后台调用 /init：本地无标记时触发，不等待、不阻塞主流程
export function fireD1Init(key: string, secret: string): void {
  if (isD1KeyInited(key)) return;
  fetch(`${D1_API_BASE}/init`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key, secret }),
  })
    .then((res) => {
      if (res.ok) markD1KeyInited(key);
    })
    .catch(() => { /* 静默失败，下次触发时重试 */ });
}

// --- Types ---

/** 流式下载写入句柄（FS Access 或 Blob 回退） */
export type DownloadWriter = {
  write(chunk: Uint8Array): Promise<void>;
  close(): Promise<void>;
  /** 中途失败时丢弃未完成文件（FS Access）或取消 Blob 组装 */
  abort(): Promise<void>;
  /** fs=另存为流式落盘；blob=内存拼装后 &lt;a download&gt; 回退 */
  mode: 'fs' | 'blob';
};

export interface InputData {
  pubkey: string;
  salt?: string;
  ver?: string;
  kdfHash?: string;
  kdfIterations?: number;
  type?: 'phrase' | 'pubkey';
  private?: string;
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

export interface AppState {
  G_Input: InputData | undefined;
  currentSalt: string | undefined;
  fileMode: boolean;
  fileData: File | null;
  fileName: string | null;
  fileCipher: string | Uint8Array | null;
  folderFiles: FolderFile[] | null;
  xFileId: string | null;
  /** 旧书签身份仍是 25519 公钥时，口令派生出的 P-521 公钥。新加密只用它。 */
  p521Pub?: string;
  /** 从 legacy.pubEnc 解开的旧公钥，只放在内存里。 */
  legacyUnlocked?: string;
  /** 这次打开里已经把旧文件夹改成 salt 名字。 */
  driveSettledSalt?: string;
  decryptXFile: ((
    privkey: string,
    pubkey: string,
    salt: string,
    filename: string,
    opts?: { sink?: DownloadWriter }
  ) => Promise<void>) | null;
}

export function createAppState(): AppState {
  return {
    G_Input: undefined,
    currentSalt: undefined,
    fileMode: false,
    fileData: null,
    fileName: null,
    fileCipher: null,
    folderFiles: null,
    xFileId: null,
    decryptXFile: null,
  };
}

// --- UI Helpers ---

export function openUrl(url: string) {
  if (/Mobi|Android|iPhone|iPad|iPod/i.test(navigator.userAgent)) {
    location.href = url;
  } else {
    window.open(url, "_blank");
  }
}

export function getPlainText() {
  let input = document.getElementById("plaintext") as HTMLTextAreaElement;
  return input?.value;
}

export function getResultText() {
  let input = document.getElementById("resultText") as HTMLTextAreaElement;
  return input?.value;
}

export function setPlainText(str: string) {
  let input = document.getElementById("plaintext") as HTMLTextAreaElement;
  if (input) input.value = str;
}

export function setSyncStatus(str: string) {
  const el = document.getElementById("syncStatus");
  if (el) el.textContent = str;
}

export function setResultText(str: string) {
  const el = document.getElementById("resultText") as HTMLTextAreaElement;
  const copyBtn = document.getElementById("resultCopyBtn");
  if (el) {
    el.value = str;
  }
  if (copyBtn) copyBtn.style.display = str ? '' : 'none';
}

export function setErrMsg(str: string) {
  console.log(str);
  alert(str);
}

export function maskKey(key: string): string {
  if (key.length <= 6) return key;
  const stars = Math.min(key.length - 6, 5);
  return key.slice(0, 3) + '*'.repeat(stars) + key.slice(-3);
}

export function showSaltInfo(salt: string, state: AppState) {
  state.currentSalt = salt;
  const row = document.getElementById("saltRow");
  const el = document.getElementById("salt");
  if (!row || !el) return;
  el.textContent = salt;
  row.style.display = "flex";
}

export function showMaskedPrivkey(privkey: string) {
  const row = document.getElementById("bmPrivkeyRow");
  const el = document.getElementById("bmPrivkey");
  if (!row || !el) return;
  el.textContent = maskKey(privkey);
  row.style.display = "flex";
}

// --- File Mode UI ---

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  return (bytes / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
}

export function enterFileMode(state: AppState, file: File) {
  state.fileMode = true;
  state.fileData = file;
  state.fileName = file.name;
  state.folderFiles = null;
  state.xFileId = null;

  // Hide text mode UI
  const plaintext = document.getElementById("plaintext");
  const resultCard = document.getElementById("resultCard");
  const encryptBtn = document.getElementById("encryptBtn");
  const decryptBtn = document.getElementById("decryptBtn");
  const saveToCf = document.getElementById("saveToCloudflare");
  const restoreFromCf = document.getElementById("restoreFromCloudflare");

  if (plaintext) plaintext.style.display = 'none';
  if (resultCard) resultCard.style.display = 'none';
  if (encryptBtn) encryptBtn.style.display = 'none';
  if (decryptBtn) decryptBtn.style.display = 'none';
  if (saveToCf) saveToCf.style.display = 'none';
  if (restoreFromCf) restoreFromCf.style.display = 'none';

  // Show file mode UI
  showFilePreview(file);

  // Show gdriveDesc with plain filename (JSON wrapping happens at save time)
  const gdriveDescEl = document.getElementById("gdriveDesc") as HTMLInputElement;
  if (gdriveDescEl) {
    gdriveDescEl.value = file.name;
    gdriveDescEl.style.display = '';
  }

  setSyncStatus(messages.fileModeEntered);
}

export function enterFolderMode(state: AppState, files: FolderFile[]) {
  state.fileMode = true;
  state.fileData = null;
  state.fileName = null;
  state.fileCipher = null;
  state.folderFiles = files;
  state.xFileId = null;

  const plaintext = document.getElementById("plaintext");
  const resultCard = document.getElementById("resultCard");
  const encryptBtn = document.getElementById("encryptBtn");
  const decryptBtn = document.getElementById("decryptBtn");
  const saveToCf = document.getElementById("saveToCloudflare");
  const restoreFromCf = document.getElementById("restoreFromCloudflare");

  if (plaintext) plaintext.style.display = 'none';
  if (resultCard) resultCard.style.display = 'none';
  if (encryptBtn) encryptBtn.style.display = 'none';
  if (decryptBtn) decryptBtn.style.display = 'none';
  if (saveToCf) saveToCf.style.display = 'none';
  if (restoreFromCf) restoreFromCf.style.display = 'none';

  showFolderPreview(files);

  const gdriveDescEl = document.getElementById("gdriveDesc") as HTMLInputElement;
  if (gdriveDescEl) gdriveDescEl.style.display = 'none';

  setSyncStatus(messages.folderModeEntered);
}

export function exitFileMode(state: AppState) {
  state.fileMode = false;
  state.fileData = null;
  state.fileName = null;
  state.fileCipher = null;
  state.folderFiles = null;
  state.xFileId = null;

  // Show text mode UI
  const plaintext = document.getElementById("plaintext");
  const resultCard = document.getElementById("resultCard");
  const encryptBtn = document.getElementById("encryptBtn");
  const decryptBtn = document.getElementById("decryptBtn");
  const saveToCf = document.getElementById("saveToCloudflare");
  const restoreFromCf = document.getElementById("restoreFromCloudflare");
  const filePreview = document.getElementById("filePreview");
  const fileLocked = document.getElementById("fileLocked");

  if (plaintext) plaintext.style.display = '';
  if (resultCard) resultCard.style.display = '';
  if (encryptBtn) encryptBtn.style.display = '';
  if (decryptBtn) {
    decryptBtn.style.display = '';
    const btnTitle = decryptBtn.querySelector('.btnTitle');
    if (btnTitle) btnTitle.textContent = messages.btnDecryptText;
  }
  if (saveToCf) saveToCf.style.display = '';
  if (restoreFromCf) restoreFromCf.style.display = '';
  if (filePreview) filePreview.style.display = 'none';
  if (fileLocked) fileLocked.style.display = 'none';
  const gdriveDescEl = document.getElementById("gdriveDesc") as HTMLInputElement;
  if (gdriveDescEl) gdriveDescEl.style.display = '';

  // Clear file preview content and revoke blob URLs
  const previewContent = document.getElementById("filePreviewContent");
  if (previewContent) {
    const mediaElements = previewContent.querySelectorAll('img[src^="blob:"], video[src^="blob:"]');
    mediaElements.forEach(el => {
      const src = el.getAttribute('src');
      if (src) URL.revokeObjectURL(src);
    });
    previewContent.innerHTML = '';
  }

  setSyncStatus(messages.fileModeExited);
}

export function showFilePreview(file: File) {
  const preview = document.getElementById("filePreview");
  const previewContent = document.getElementById("filePreviewContent");

  if (!preview || !previewContent) return;

  // Clear any existing blob URLs
  const existingMedia = previewContent.querySelectorAll('img[src^="blob:"], video[src^="blob:"]');
  existingMedia.forEach(el => {
    const src = el.getAttribute('src');
    if (src) URL.revokeObjectURL(src);
  });

  previewContent.innerHTML = '';

  if (file.type.startsWith('image/')) {
    const url = URL.createObjectURL(file);
    const img = document.createElement('img');
    img.src = url;
    img.className = 'file-preview-image';
    img.alt = file.name;
    previewContent.appendChild(img);
  } else if (file.type.startsWith('video/')) {
    const url = URL.createObjectURL(file);
    const video = document.createElement('video');
    video.src = url;
    video.className = 'file-preview-video';
    video.muted = true;
    video.style.maxHeight = '300px';
    previewContent.appendChild(video);
  } else {
    const size = formatFileSize(file.size);
    const doc = document.createElement('div');
    doc.className = 'file-preview-doc';
    doc.innerHTML = `<span class="file-icon">📄</span>`;
    const info = document.createElement('div');
    info.className = 'file-info';
    const nameEl = document.createElement('div');
    nameEl.className = 'file-info-name';
    nameEl.textContent = file.name;
    const sizeEl = document.createElement('div');
    sizeEl.className = 'file-info-size';
    sizeEl.textContent = size;
    info.appendChild(nameEl);
    info.appendChild(sizeEl);
    doc.appendChild(info);
    previewContent.appendChild(doc);
  }

  preview.style.display = '';
}

export function showFolderPreview(files: FolderFile[]) {
  const preview = document.getElementById("filePreview");
  const previewContent = document.getElementById("filePreviewContent");
  if (!preview || !previewContent) return;

  const existingMedia = previewContent.querySelectorAll('img[src^="blob:"], video[src^="blob:"]');
  existingMedia.forEach(el => {
    const src = el.getAttribute('src');
    if (src) URL.revokeObjectURL(src);
  });
  previewContent.innerHTML = '';

  const total = files.reduce((s, f) => s + f.file.size, 0);
  const wrap = document.createElement('div');
  wrap.style.cssText = 'width:100%;text-align:left;';
  const head = document.createElement('div');
  head.style.cssText = 'display:flex;align-items:center;gap:8px;margin-bottom:8px;';
  head.innerHTML = `<span class="file-icon">📁</span>`;
  const info = document.createElement('div');
  info.innerHTML = `<div class="file-info-name">${files.length} ${messages.folderFileCount}</div>
    <div class="file-info-size">${formatFileSize(total)}</div>`;
  head.appendChild(info);
  wrap.appendChild(head);

  const list = document.createElement('div');
  list.style.cssText = 'max-height:220px;overflow:auto;font-size:0.8125rem;color:#555;';
  const shown = files.slice(0, 40);
  shown.forEach((f) => {
    const row = document.createElement('div');
    row.style.cssText = 'padding:2px 0;word-break:break-all;';
    const streamMark = f.file.size > __LARGE_FILE_THRESHOLD__ ? ' [X]' : '';
    row.textContent = `${f.relPath} (${formatFileSize(f.file.size)})${streamMark}`;
    list.appendChild(row);
  });
  if (files.length > 40) {
    const more = document.createElement('div');
    more.style.color = '#999';
    more.textContent = `… +${files.length - 40}`;
    list.appendChild(more);
  }
  wrap.appendChild(list);
  previewContent.appendChild(wrap);
  preview.style.display = '';
}

export function showFileLocked() {
  const fileLocked = document.getElementById("fileLocked");
  const filePreview = document.getElementById("filePreview");
  if (fileLocked) fileLocked.style.display = 'flex';
  if (filePreview) filePreview.style.display = 'none';
}

export function hideFileLocked() {
  const fileLocked = document.getElementById("fileLocked");
  if (fileLocked) fileLocked.style.display = 'none';
}

export function bindFilePaste(_ec: any, state: AppState) {
  document.addEventListener('paste', (e: ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;

    for (const item of items) {
      if (item.kind === 'file') {
        e.preventDefault();
        const file = item.getAsFile();
        if (file) {
          enterFileMode(state, file);
        }
        return;
      }
    }
  });

  const overlay = document.getElementById('dropOverlay');
  let dragDepth = 0;
  const hasFiles = (e: DragEvent) => !!e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files');

  document.addEventListener('dragenter', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    dragDepth++;
    if (overlay) overlay.style.display = 'flex';
  });
  document.addEventListener('dragover', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    e.dataTransfer!.dropEffect = 'copy';
  });
  document.addEventListener('dragleave', (e) => {
    if (!hasFiles(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0 && overlay) overlay.style.display = 'none';
  });
  document.addEventListener('drop', async (e) => {
    if (!e.dataTransfer) return;
    e.preventDefault();
    dragDepth = 0;
    if (overlay) overlay.style.display = 'none';
    try {
      const { kind, files } = await collectFromDataTransfer(e.dataTransfer);
      if (!files.length) {
        setErrMsg(messages.errEmptyFolder);
        return;
      }
      if (kind === 'file' && files.length === 1) {
        enterFileMode(state, files[0].file);
      } else {
        enterFolderMode(state, files);
      }
    } catch (err) {
      setErrMsg((err as Error).message || messages.errEmptyFolder);
    }
  });

  const folderPicker = document.getElementById('folderPicker') as HTMLInputElement | null;
  const pickFolderBtn = document.getElementById('pickFolderBtn');
  if (folderPicker && pickFolderBtn) {
    pickFolderBtn.onclick = () => folderPicker.click();
    folderPicker.onchange = () => {
      if (!folderPicker.files?.length) return;
      const files = collectFromFileList(folderPicker.files);
      folderPicker.value = '';
      if (!files.length) {
        setErrMsg(messages.errEmptyFolder);
        return;
      }
      enterFolderMode(state, files);
    };
  }
}

export function bindFileRemoveBtn(state: AppState) {
  const btn = document.getElementById("fileRemoveBtn");
  if (!btn) return;
  btn.onclick = () => {
    exitFileMode(state);
  };
}

export function enterFileModeUI(state: AppState, fileName?: string, cipher?: string | Uint8Array, xFileId?: string) {
  state.fileMode = true;
  state.fileData = null;
  state.fileName = fileName || null;
  state.fileCipher = cipher || null;
  state.folderFiles = null;
  state.xFileId = xFileId || null;

  const encryptBtn = document.getElementById("encryptBtn");
  const plaintext = document.getElementById("plaintext");
  const resultCard = document.getElementById("resultCard");
  const saveToCf = document.getElementById("saveToCloudflare");
  const restoreFromCf = document.getElementById("restoreFromCloudflare");
  const gdriveDescEl = document.getElementById("gdriveDesc");

  if (encryptBtn) encryptBtn.style.display = 'none';
  if (plaintext) plaintext.style.display = 'none';
  if (resultCard) resultCard.style.display = 'none';
  if (saveToCf) saveToCf.style.display = 'none';
  if (restoreFromCf) restoreFromCf.style.display = 'none';
  if (gdriveDescEl) gdriveDescEl.style.display = 'none';
}

// --- Crypto ---

export function generateRandomSalt(ec: any): string {
  const bytes = crypto.getRandomValues(new Uint8Array(33));
  return ec.base64Encode(bytes);
}

export async function pbkdf2(
  phrase: string,
  saltStr: string,
  ec: any,
  kdf?: { ver?: string; hash: string; iterations: number }
) {
  let substl = crypto.subtle;
  let keyRaw = new TextEncoder().encode(phrase);
  let key = await substl.importKey("raw", keyRaw, "PBKDF2", false, [
    "deriveBits",
  ]);
  let iterations = kdf?.iterations ?? KDF_V2.iterations;
  let hash = kdf?.hash ?? KDF_V2.hash;

  let pbkdf2Params = {
    name: "PBKDF2",
    hash,
    iterations,
    salt: new TextEncoder().encode(saltStr),
  };
  const bits = kdf?.ver === KDF_V3.ver ? 576 : 256;
  let af = await substl.deriveBits(pbkdf2Params, key, bits);
  let arrPri = new Uint8Array(af);
  if (arrPri.length === 72) return ec.keyPairFromSeed(arrPri);
  return ec.generateNewKeyPair(ec.base64Encode(arrPri));
}

export async function generateKeySecret(ec: any, pubkey: string, salt: string): Promise<{ key: string; secret: string }> {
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

export async function generateKey(ec: any, pubkey: string, salt: string): Promise<string> {
  return (await generateKeySecret(ec, pubkey, salt)).key;
}

export async function generateContentKey(pubkey: string, salt: string): Promise<CryptoKey> {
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
  const keyBuffer = await crypto.subtle.sign("HMAC", keyKey, encoder.encode("d1_content"));
  const keyArray = new Uint8Array(keyBuffer).slice(0, 32);
  return crypto.subtle.importKey(
    "raw",
    keyArray,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function aesGcmEncrypt(data: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    data
  );
  const result = new Uint8Array(iv.length + encrypted.byteLength);
  result.set(iv, 0);
  result.set(new Uint8Array(encrypted), iv.length);
  return result;
}

export async function aesGcmDecrypt(data: Uint8Array, key: CryptoKey): Promise<Uint8Array> {
  const iv = data.slice(0, 12);
  const ciphertext = data.slice(12);
  return crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );
}

// --- File Encryption/Decryption (F. format) ---

/** 旧点号数据用的身份。新的冒号数据用 salt，不走这里。 */
export function cloudIdentity(state: AppState): string {
  if (state.legacyUnlocked) return state.legacyUnlocked;
  if (state.G_Input?.legacyPub) return state.G_Input.legacyPub;
  const pub = state.G_Input?.pubkey || '';
  return isX25519Pub(pub) ? pub : '';
}

/** Drive 目录。25519 书签在切换前仍用 P- 名字；其余有 salt 的书签用 salt 派生的 D- 名字。 */
export function driveFolderOf(state: AppState): Promise<string> {
  return driveFolderName(state.G_Input);
}

export async function settleDriveFolder(
  manager: { isAuthorized(): boolean; renameFolderByName(fromName: string, toName: string): Promise<void> },
  state: AppState,
  opts?: { authorize?: boolean },
): Promise<void> {
  const input = state.G_Input;
  if (!input?.salt || !input.pubkey || isX25519Pub(input.pubkey)) return;
  if (state.driveSettledSalt === input.salt) return;
  if (!opts?.authorize && !manager.isAuthorized()) return;
  await renameOntoSaltFolder(input, (from, to) => manager.renameFolderByName(from, to));
  state.driveSettledSalt = input.salt;
}

export async function unlockLegacyPub(ec: any, state: AppState, privB64: string): Promise<void> {
  const enc = legacyRecord(state.G_Input).pubEnc;
  const salt = state.G_Input?.salt;
  if (!enc || !salt) return;
  const old = await openLegacyPub(ec.base64Decode(privB64), salt, enc);
  const kp = await ec.generateNewKeyPair(privB64);
  if (kp.publicX25519 !== old) throw new Error(messages.errPubkeyMismatchPrivkey);
  state.legacyUnlocked = old;
}

export async function sealBookmark(ec: any, data: InputData, upgraded = false): Promise<string> {
  const arr = new TextEncoder().encode(JSON.stringify(data));
  const dataBuff = await ec.encrypt(WEB_P521_PUBLIC, arr);
  const b64 = ec.base64Encode(dataBuff, 1).replace(/[\r\n]/g, '');
  const flag = upgraded ? '&upgraded=1' : '';
  return `${location.origin}${location.pathname}?t=${new Date().toISOString()}${flag}#&data2=${encodeURIComponent(b64)}`;
}

function mountNotice(text: string, background: string, color: string, border: string): HTMLDivElement | undefined {
  if (document.getElementById('upgradeBookmark')) return undefined;
  const box = document.createElement('div');
  box.id = 'upgradeBookmark';
  box.style.cssText = `margin:1rem 0;padding:0.75rem 1rem;background:${background};border:1px solid ${border};border-radius:8px;color:${color};`;
  box.textContent = text;
  const contain = document.querySelector('.contain');
  const h1 = contain?.querySelector('h1');
  if (contain && h1) contain.insertBefore(box, h1.nextSibling);
  else contain?.prepend(box);
  return box;
}

export function consumeUpgradeNotice() {
  const q = new URLSearchParams(location.search);
  if (q.get('upgraded') !== '1') return;
  q.delete('upgraded');
  const search = q.toString();
  history.replaceState(null, '', `${location.pathname}${search ? '?' + search : ''}${location.hash}`);
  mountNotice(messages.upgradeDone, '#e8f5e9', '#1b5e20', '#45b787');
}

function bookmarkNeedsSeal(state: AppState): boolean {
  const old = state.G_Input;
  if (!old?.pubkey || !old.salt) return false;
  try {
    if (ecPubIsX25519(old.pubkey)) return true;
  } catch { /* fall through */ }
  return !!old.legacyPub && !legacyRecord(old).pubEnc;
}

function ecPubIsX25519(pub: string): boolean {
  return isX25519Pub(pub);
}

function failUpgrade(msg: string): never {
  throw new Error(msg);
}

async function upgradeLegacyBookmark(ec: any, state: AppState, btn?: HTMLButtonElement) {
  const old = state.G_Input;
  if (!old?.pubkey || !old.salt || btn?.disabled || !bookmarkNeedsSeal(state)) return;
  const oldPub = old.legacyPub || old.pubkey;
  if (!isX25519Pub(oldPub)) return;
  if (btn) btn.disabled = true;
  try {
    const phrase = (document.getElementById("keyphrase") as HTMLInputElement)?.value.trim() || "";
    if (!old.private && !phrase) failUpgrade(messages.errEmptyPhrase);
    try {
      await beginDriveAuth();
    } catch (error) {
      const msg = (error as Error).message || "";
      failUpgrade(/authorization|授权/i.test(msg) ? messages.gdriveAuthFailed : msg);
    }
    let kp;
    if (old.private) {
      kp = await ec.generateNewKeyPair(old.private);
    } else {
      const kdf = {
        hash: old.kdfHash || KDF_V2.hash,
        iterations: old.kdfIterations || KDF_V2.iterations,
      };
      kp = await pbkdf2(phrase, old.salt, ec, kdf);
    }
    if (!ec.bookmarkMatches(kp, old.pubkey) || kp.publicX25519 !== oldPub) {
      failUpgrade(messages.errPubkeyMismatchPhrase);
    }
    await renameOntoSaltFolder(old, (from, to) => renameLegacyDriveFolders(from, to), oldPub);
    const pubEnc = await sealLegacyPub(ec.base64Decode(kp.private), old.salt, oldPub);
    const { key: d1Key, secret: d1Secret } = await generateKeySecret(ec, oldPub, old.salt);
    const {
      private: _priv,
      legacyPub: _legacy,
      driveFolder: _driveFolder,
      driveFrom: _driveFrom,
      legacyPubEnc: _pubEnc,
      d1Key: _d1Key,
      d1Secret: _d1Secret,
      legacy: _oldLegacy,
      ...rest
    } = old;
    const next: InputData = {
      ...rest,
      pubkey: kp.public,
      legacy: { pubEnc, d1Key, d1Secret },
    };
    location.replace(await sealBookmark(ec, next, true));
  } catch (error) {
    const msg = (error as Error).message || String(error);
    if (!document.getElementById("upgradeDriveStatus")) setErrMsg(msg);
    throw error instanceof Error ? error : new Error(msg);
  } finally {
    if (btn) btn.disabled = false;
  }
}

/** 旧书签不能直接加密。返回 true 表示已提示或正在更新书签链接。 */
export async function interceptOldBookmarkEncrypt(ec: any, state: AppState): Promise<boolean> {
  const pub = state.G_Input?.pubkey;
  if (!pub || !isX25519Pub(pub)) return false;
  const phrase = (document.getElementById('keyphrase') as HTMLInputElement)?.value.trim() || '';
  if (!phrase && !state.G_Input?.private) {
    showLegacyUpgrade(ec, state);
    return true;
  }
  try {
    beginDriveAuth();
    await upgradeLegacyBookmark(ec, state);
  } catch { /* 弹框或 alert 已提示 */ }
  return true;
}

function showLegacyUpgrade(ec: any, state: AppState) {
  if (!bookmarkNeedsSeal(state)) return;
  const fromKey = !!state.G_Input?.private;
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
      const keyphrase = document.getElementById("keyphrase") as HTMLInputElement | null;
      if (keyphrase && phrase) keyphrase.value = phrase;
      await upgradeLegacyBookmark(ec, state);
    },
    onLater: () => showUpgradeReminder(messages.upgradeDialogReason + ' ' + messages.upgradeDialogBody, messages.upgradeDialogAction, () => showLegacyUpgrade(ec, state)),
  });
}

export async function encryptPubkeyFor(ec: any, state: AppState): Promise<string> {
  const id = state.G_Input?.pubkey;
  if (!id) throw new Error(messages.errEmptyPubkey);
  if (ec.pubKind(id) === "p521") return id;
  if (state.p521Pub) return state.p521Pub;
  if (state.G_Input?.private) {
    const kp = await ec.generateNewKeyPair(state.G_Input.private);
    if (!ec.bookmarkMatches(kp, id)) throw new Error(messages.errPubkeyMismatchPhrase);
    state.p521Pub = kp.public;
    return kp.public;
  }
  throw new Error(messages.errNeedP521Phrase);
}

export async function encryptFileContent(ec: any, fileBytes: Uint8Array, pubkey: string, salt: string, encryptPub?: string): Promise<string> {
  let enc = await ec.encrypt(encryptPub || pubkey, fileBytes);
  let cipher = ec.base64Encode(enc, 0);

  const contentKey = await generateContentKey(salt, salt);
  const cipherBytes = ec.base64Decode(cipher, 0);
  const encryptedCipher = await aesGcmEncrypt(cipherBytes, contentKey);
  const e2 = ec.base64Encode(encryptedCipher, 0, 2);
  return 'F:' + e2;
}

export async function decryptFileContent(ec: any, ciphertext: string, privkey: string, pubkey: string, salt: string): Promise<Uint8Array> {
  const identity = layerIdentity(ciphertext, salt, pubkey);
  const fBase64 = ciphertext.slice(2);

  let encryptedData: Uint8Array;
  try {
    encryptedData = ec.base64Decode(fBase64);
  } catch {
    throw new Error(messages.errDecodeFile);
  }

  // Layer 2 decrypt
  let decryptedBuffer: ArrayBuffer;
  try {
    decryptedBuffer = await aesGcmDecrypt(encryptedData, await generateContentKey(identity, salt));
  } catch {
    throw new Error(messages.errDecryptAes);
  }

  // Layer 1 decrypt
  return await ec.decrypt(privkey, new Uint8Array(decryptedBuffer));
}

// --- File Encryption/Decryption (B. binary format) ---

export async function encryptFileContentBinary(ec: any, fileBytes: Uint8Array, pubkey: string, salt: string, encryptPub?: string): Promise<Uint8Array> {
  let enc = await ec.encrypt(encryptPub || pubkey, fileBytes);
  let cipher = ec.base64Encode(enc, 0);

  const contentKey = await generateContentKey(salt, salt);
  const cipherBytes = ec.base64Decode(cipher, 0);
  const encryptedCipher = await aesGcmEncrypt(cipherBytes, contentKey);

  const prefix = new TextEncoder().encode('B:');
  const result = new Uint8Array(prefix.length + encryptedCipher.length);
  result.set(prefix, 0);
  result.set(encryptedCipher, prefix.length);
  return result;
}

export async function decryptFileContentBinary(ec: any, data: Uint8Array, privkey: string, pubkey: string, salt: string): Promise<Uint8Array> {
  const identity = layerIdentity(data, salt, pubkey);
  const encryptedData = data.slice(2);

  let decryptedBuffer: ArrayBuffer;
  try {
    decryptedBuffer = await aesGcmDecrypt(encryptedData, await generateContentKey(identity, salt));
  } catch {
    throw new Error(messages.errDecryptAes);
  }

  return await ec.decrypt(privkey, new Uint8Array(decryptedBuffer));
}

export function downloadFile(bytes: Uint8Array, filename: string) {
  downloadBlob(new Blob([bytes], { type: 'application/octet-stream' }), filename);
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function createBlobDownloadWriter(filename: string): DownloadWriter {
  const chunks: Uint8Array[] = [];
  let done = false;
  return {
    mode: 'blob',
    write: async (chunk) => {
      if (chunk.length) chunks.push(chunk.slice());
    },
    close: async () => {
      if (done) return;
      done = true;
      downloadBlob(new Blob(chunks as BlobPart[], { type: 'application/octet-stream' }), filename);
      chunks.length = 0;
    },
    abort: async () => {
      if (done) return;
      done = true;
      chunks.length = 0;
    },
  };
}

function isGestureOrSecurityError(e: unknown): boolean {
  const name = (e as { name?: string } | null)?.name;
  // 手势失效 / 非安全上下文：回退 Blob；AbortError（用户取消）不在此列
  return name === 'NotAllowedError' || name === 'SecurityError';
}

/**
 * 流式写入本地文件。
 * 优先 File System Access API（另存为 → createWritable，边写边落盘）；
 * 不支持或手势失效时回退为内存 Blob + &lt;a download&gt;。
 * 须在用户点击手势内尽早调用（先于 pbkdf2 / 网络 await）。
 */
export async function openDownloadWriter(
  filename: string,
  opts?: { requireFs?: boolean }
): Promise<DownloadWriter> {
  const w = window as Window & {
    showSaveFilePicker?: (opts?: {
      suggestedName?: string;
      types?: Array<{ description?: string; accept: Record<string, string[]> }>;
    }) => Promise<FileSystemFileHandle>;
  };

  if (typeof w.showSaveFilePicker === 'function') {
    try {
      // 注意：调用方须在 click 回调里尽快 await 本函数，否则会 NotAllowedError
      const handle = await w.showSaveFilePicker({ suggestedName: filename });
      const writable = await handle.createWritable();
      let done = false;
      return {
        mode: 'fs',
        write: async (chunk) => {
          if (chunk.length) await writable.write(chunk);
        },
        close: async () => {
          if (done) return;
          done = true;
          await writable.close();
        },
        abort: async () => {
          if (done) return;
          done = true;
          try { await writable.abort(); } catch { /* ignore */ }
        },
      };
    } catch (e: any) {
      // 用户取消：继续抛出
      if (e?.name === 'AbortError') throw e;
      if (opts?.requireFs || !isGestureOrSecurityError(e)) throw e;
      console.warn('[openDownloadWriter] picker failed, fallback to Blob:', e?.name || e);
    }
  } else if (opts?.requireFs) {
    throw new Error('当前浏览器不支持 showSaveFilePicker（请用 Chrome/Edge 打开）');
  } else {
    console.warn('[openDownloadWriter] showSaveFilePicker unavailable, fallback to Blob download');
  }

  return createBlobDownloadWriter(filename);
}

/** isZip 时在 sink 前接 DecompressionStream('gzip') */
export function wrapUngzip(sink: DownloadWriter, isZip: boolean): DownloadWriter {
  if (!isZip) return sink;

  const ds = new DecompressionStream('gzip');
  const gzWriter = ds.writable.getWriter();
  const pipeDone = ds.readable.pipeTo(new WritableStream<Uint8Array>({
    write: (chunk) => sink.write(chunk),
    close: () => sink.close(),
    abort: () => sink.abort(),
  }));

  let closed = false;
  return {
    mode: sink.mode,
    write: async (plain) => {
      if (plain.length) await gzWriter.write(plain);
    },
    close: async () => {
      if (closed) return;
      closed = true;
      await gzWriter.close();
      await pipeDone;
    },
    abort: async () => {
      if (closed) return;
      closed = true;
      try { await gzWriter.abort(); } catch { /* ignore */ }
      try { await sink.abort(); } catch { /* ignore */ }
    },
  };
}

/**
 * 打开保存目标；isZip 时先经 DecompressionStream。
 * 若需在网络请求前先弹另存为，请先 openDownloadWriter，再 wrapUngzip。
 */
export async function openPlainDownloadPipeline(
  filename: string,
  isZip: boolean
): Promise<DownloadWriter> {
  return wrapUngzip(await openDownloadWriter(filename), isZip);
}

// --- Button Bindings ---

export function bindDecryptBtn(ec: any, state: AppState) {
  const btn = document.getElementById("decryptBtn");
  if (!btn) return;
  btn.onclick = async () => {
    if (!state.G_Input?.pubkey || !state.G_Input?.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    // X. 云文件：在任何长 await（pbkdf2）之前先开保存目标，保住用户手势
    const xFilename = state.fileName || 'decrypted-file';
    let xSink: DownloadWriter | null = null;
    if (state.xFileId && state.decryptXFile) {
      try {
        xSink = await openDownloadWriter(xFilename);
      } catch (e: any) {
        if (e?.name === 'AbortError') return;
        setErrMsg(messages.errDecryptFile);
        return;
      }
    }

    let privkey: string;
    try {
      if (state.G_Input.private) {
        privkey = state.G_Input.private;
        await unlockLegacyPub(ec, state, privkey);
      } else {
        let input = document.getElementById("keyphrase") as HTMLInputElement;
        let phrase = input?.value.trim();
        if (!phrase) {
          setErrMsg(messages.errEmptyPhrase);
          try { await xSink?.abort(); } catch { /* ignore */ }
          return;
        }

        if (!state.G_Input.salt) {
          setErrMsg('Salt is missing from bookmark');
          try { await xSink?.abort(); } catch { /* ignore */ }
          return;
        }
        const salt = state.G_Input.salt;
        const kdf = { ver: state.G_Input.ver || KDF_V2.ver, hash: state.G_Input.kdfHash || KDF_V2.hash, iterations: state.G_Input.kdfIterations || KDF_V2.iterations };
        let kp = await pbkdf2(phrase, salt, ec, { ver: kdf.ver, hash: kdf.hash, iterations: kdf.iterations });

        if (!ec.bookmarkMatches(kp, state.G_Input.pubkey)) {
          setErrMsg(messages.errPubkeyMismatchPhrase);
          try { await xSink?.abort(); } catch { /* ignore */ }
          return;
        }
        state.p521Pub = kp.public;
        privkey = kp.private;
        await unlockLegacyPub(ec, state, privkey);
      }
    } catch (e) {
      try { await xSink?.abort(); } catch { /* ignore */ }
      throw e;
    }

    let base64: string | null = null;
    let binaryCipher: Uint8Array | null = null;
    if (state.xFileId && state.decryptXFile) {
      try {
        await state.decryptXFile(
          privkey,
          cloudIdentity(state),
          state.G_Input.salt,
          xFilename,
          xSink ? { sink: xSink } : undefined
        );
        xSink = null;
        setSyncStatus(messages.fileDecryptDownload);
        setTimeout(() => exitFileMode(state), 500);
      } catch {
        try { await xSink?.abort(); } catch { /* ignore */ }
        setErrMsg(messages.errDecryptFile);
      }
      return;
    }
    if (state.fileMode && state.fileCipher) {
      if (state.fileCipher instanceof Uint8Array) {
        binaryCipher = state.fileCipher;
      } else {
        base64 = state.fileCipher;
      }
    } else {
      base64 = getResultText()?.trim() || null;
    }

    // B. binary format
    if (binaryCipher) {
      if (!(binaryCipher[0] === 0x42 && (binaryCipher[1] === 0x2e || binaryCipher[1] === 0x3a))) {
        setErrMsg(messages.errNeedFormat);
        return;
      }
      try {
        const fileBytes = await decryptFileContentBinary(ec, binaryCipher, privkey, cloudIdentity(state), state.G_Input.salt);
        const filename = state.fileData?.name || state.fileName || 'decrypted-file';
        downloadFile(fileBytes, filename);
        setSyncStatus(messages.fileDecryptDownload);
        setTimeout(() => exitFileMode(state), 500);
        return;
      } catch {
        setErrMsg(messages.errDecryptEc);
        return;
      }
    }

    if (!base64) {
      setErrMsg(messages.errEmptyContent);
      return;
    }

    try {
      if (!wrapUsesSalt(base64) && !base64.startsWith('N.') && !base64.startsWith('F.')) {
        setErrMsg(messages.errNeedFormat);
        return;
      }
      if (base64.startsWith('N') || base64.startsWith('F')) {
        if (!wrapUsesSalt(base64) && !cloudIdentity(state)) {
          setErrMsg(messages.errDecryptNFormat);
          return;
        }
      }

      if (base64.startsWith('F.') || base64.startsWith('F:')) {
        // File mode decryption → download file
        const fileBytes = await decryptFileContent(ec, base64, privkey, cloudIdentity(state), state.G_Input.salt);
        const filename = state.fileData?.name || state.fileName || 'decrypted-file';
        downloadFile(fileBytes, filename);
        setSyncStatus(messages.fileDecryptDownload);
        // Exit file mode after successful decrypt
        setTimeout(() => exitFileMode(state), 500);
        return;
      }

      // N. format: text decryption (existing logic)
      const nBase64 = base64.slice(2);

      let encryptedData: Uint8Array;
      try {
        encryptedData = ec.base64Decode(nBase64);
      } catch {
        setErrMsg(messages.errDecodeBase64);
        return;
      }

      let decryptedBuffer: ArrayBuffer;
      try {
        decryptedBuffer = await aesGcmDecrypt(encryptedData, await generateContentKey(layerIdentity(base64, state.G_Input.salt, cloudIdentity(state)), state.G_Input.salt));
      } catch {
        setErrMsg(messages.errDecryptAes);
        return;
      }

      let dec: Uint8Array;
      try {
        dec = await ec.decrypt(privkey, new Uint8Array(decryptedBuffer));
      } catch {
        setErrMsg(messages.errDecryptEc);
        return;
      }

      let te = new TextDecoder();
      setPlainText(te.decode(dec));
    } catch (error) {
      const errMsg = (error as Error).message;
      if (errMsg.includes('老格式不支持')) {
        setErrMsg('此内容使用老格式加密，请使用 Legacy 版本解密');
      } else {
        setErrMsg(errMsg);
      }
      console.log(error);
    }
  };
}

export async function computePhash(ec: any, plainText: string, salt: string): Promise<string> {
  const encoder = new TextEncoder();
  const phashKeyData = encoder.encode('phash' + salt);
  const phashKey = await crypto.subtle.importKey(
    'raw', phashKeyData, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']
  );
  const phashBuffer = await crypto.subtle.sign("HMAC", phashKey, encoder.encode(plainText));
  const phashArray = new Uint8Array(phashBuffer).slice(0, 32);
  return ec.base64Encode(phashArray, 1);
}

/** 与 computePhash 相同：HMAC-SHA-512(key=`phash`+salt)，取前 32 字节。文件内容用 hash-wasm 流式计算。 */
export async function computeFilePhash(ec: any, data: Blob | Uint8Array, salt: string): Promise<string> {
  const { createHMAC, createSHA512 } = await import('hash-wasm');
  const key = new TextEncoder().encode('phash' + salt);
  const hmac = await createHMAC(createSHA512(), key);
  hmac.init();
  if (data instanceof Uint8Array) {
    hmac.update(data);
  } else {
    const CHUNK = 1024 * 1024;
    let offset = 0;
    while (offset < data.size) {
      const end = Math.min(offset + CHUNK, data.size);
      const buf = new Uint8Array(await data.slice(offset, end).arrayBuffer());
      hmac.update(buf);
      offset = end;
    }
  }
  const digest = hmac.digest('binary').slice(0, 32);
  return ec.base64Encode(digest, 1);
}

export function bindSaveBtn(ec: any, state: AppState) {
  const btn = document.getElementById("saveToCloudflare");
  if (!btn) return;
  btn.onclick = async () => {
    if (await interceptOldBookmarkEncrypt(ec, state)) return;
    if (!state.G_Input?.pubkey || !state.G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    const plainText = getPlainText();
    if (!plainText) {
      setErrMsg(messages.errEmptyContent);
      return;
    }

    const salt = state.G_Input!.salt!;
    let encPub: string;
    try {
      encPub = await encryptPubkeyFor(ec, state);
    } catch (error) {
      setErrMsg((error as Error).message);
      return;
    }
    const { key: rawKey, secret } = await generateKeySecret(ec, salt, salt);
    const key = encodeURIComponent(rawKey);
    // 后台 init（不阻塞），使该 key 后续可删除
    fireD1Init(rawKey, secret);

    let te = new TextEncoder();
    let enc = await ec.encrypt(encPub, te.encode(plainText));
    let cipher = ec.base64Encode(enc, 0);

    const contentKey = await generateContentKey(salt, salt);
    const cipherBytes = ec.base64Decode(cipher, 0);
    const encryptedCipher = await aesGcmEncrypt(cipherBytes, contentKey);
    const e2 = ec.base64Encode(encryptedCipher, 0, 2);
    const finalTxt = 'N:' + e2;
    setResultText(finalTxt);
    const content = encodeURIComponent(finalTxt);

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

    const url = `https://msgbrd.vercel.app/#key=${key}&phash=${phash}&content=${content}&expire=18`;
    openUrl(url);
    setSyncStatus(messages.saveSuccess);
  };
}

export function bindRestoreBtn(ec: any, state: AppState) {
  const btn = document.getElementById("restoreFromCloudflare");
  if (!btn) return;
  btn.onclick = async () => {
    if (!state.G_Input?.pubkey || !state.G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    const salt = state.G_Input.salt;
    const key = encodeURIComponent(await generateKey(ec, salt, salt));
    const url = `https://msgbrd.vercel.app/list#key=${key}`;
    openUrl(url);
  };
}

export async function encryptContent(ec: any, plainText: string, pubkey: string, salt: string, encryptPub?: string): Promise<string> {
  let te = new TextEncoder();
  let enc = await ec.encrypt(encryptPub || pubkey, te.encode(plainText));
  let cipher = ec.base64Encode(enc, 0);

  const contentKey = await generateContentKey(salt, salt);
  const cipherBytes = ec.base64Decode(cipher, 0);
  const encryptedCipher = await aesGcmEncrypt(cipherBytes, contentKey);
  const e2 = ec.base64Encode(encryptedCipher, 0, 2);
  return 'N:' + e2;
}

export function bindEncryptBtn(ec: any, state: AppState) {
  const btn = document.getElementById("encryptBtn");
  if (!btn) return;
  btn.onclick = async () => {
    if (await interceptOldBookmarkEncrypt(ec, state)) return;
    if (!state.G_Input?.pubkey || !state.G_Input.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    const plainText = getPlainText();
    if (!plainText) {
      setErrMsg(messages.errEmptyContent);
      return;
    }

    const salt = state.G_Input!.salt!;
    try {
      const ciphertext = await encryptContent(ec, plainText, state.G_Input.pubkey, salt, await encryptPubkeyFor(ec, state));
      setResultText(ciphertext);
    } catch (error) {
      setErrMsg((error as Error).message);
    }
  };
}

export function bindCopyResultBtn() {
  const copyBtn = document.getElementById("resultCopyBtn");
  if (!copyBtn) return;
  copyBtn.onclick = () => {
    const el = document.getElementById("resultText") as HTMLTextAreaElement;
    if (el && el.value) {
      navigator.clipboard.writeText(el.value).then(() => {
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
      });
    }
  };
}

export function bindPlainCopyBtn() {
  const copyBtn = document.getElementById("plainCopyBtn");
  if (!copyBtn) return;
  copyBtn.onclick = () => {
    const el = document.getElementById("plaintext") as HTMLTextAreaElement;
    if (el && el.value) {
      navigator.clipboard.writeText(el.value).then(() => {
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = 'Copy'; }, 1500);
      });
    }
  };
}

export function bindComputePrivkeyBtn(ec: any, state: AppState) {
  const btn = document.getElementById("computePrivkeyBtn");
  if (!btn) return;
  btn.onclick = async () => {
    if (!state.G_Input?.pubkey || !state.G_Input?.salt) {
      setErrMsg(messages.errNeedBookmark);
      return;
    }

    let input = document.getElementById("keyphrase") as HTMLInputElement;
    let phrase = input?.value.trim();
    if (!phrase) {
      setErrMsg(messages.errEmptyPhrase);
      return;
    }

    const salt = state.G_Input.salt;
    const kdf = { ver: state.G_Input.ver || KDF_V2.ver, hash: state.G_Input.kdfHash || KDF_V2.hash, iterations: state.G_Input.kdfIterations || KDF_V2.iterations };
    let kp = await pbkdf2(phrase, salt, ec, { ver: kdf.ver, hash: kdf.hash, iterations: kdf.iterations });

    if (!ec.bookmarkMatches(kp, state.G_Input.pubkey)) {
      setErrMsg(messages.errPubkeyMismatchPhrase);
      return;
    }

    state.p521Pub = kp.public;
    state.G_Input.private = kp.private;
    await unlockLegacyPub(ec, state, kp.private);

    const passphraseContent = document.getElementById("passphraseContent");
    const passphraseSuccess = document.getElementById("passphraseSuccess");
    if (passphraseContent) passphraseContent.style.display = 'none';
    if (passphraseSuccess) passphraseSuccess.style.display = 'block';
  };
}

// --- Bookmark Decode & Init ---

export async function initBookmark(ec: any, state: AppState): Promise<boolean> {
  consumeUpgradeNotice();
  let search = new URLSearchParams(location.hash);

  let data = search.get("data") as string;
  let data2 = search.get("data2") as string;

  if (data2) {
    data = data2;
  }

  if (!data) {
    return false;
  }

  const blob = ec.base64Decode(data, data2 ? 1 : 0);
  if (blob.length < 8) throw "data too short";
  const pubLen = blob[6] | (blob[7] << 8);
  let plainBf = await ec.decrypt(pubLen === 133 ? WEB_P521_PRIVATE : WEB_PRIVATE, blob);
  let plain = new TextDecoder().decode(plainBf);

  let jsonObj = JSON.parse(plain) as InputData;

  if (jsonObj) {
    state.G_Input = jsonObj;
    let inputDataElement = document.getElementById("inputData")!;
    inputDataElement.style.display = 'block';

    const displayData = {
      ...state.G_Input,
      legacy: state.G_Input.legacy ? { ...state.G_Input.legacy } : undefined,
    };
    if (displayData.salt) displayData.salt = maskKey(displayData.salt);
    if (displayData.private) displayData.private = maskKey(displayData.private);
    if (displayData.legacy?.pubEnc) displayData.legacy.pubEnc = maskKey(displayData.legacy.pubEnc);
    if (displayData.legacy?.d1Key) displayData.legacy.d1Key = maskKey(displayData.legacy.d1Key);
    if (displayData.legacy?.d1Secret) displayData.legacy.d1Secret = maskKey(displayData.legacy.d1Secret);
    if (displayData.legacyPubEnc) displayData.legacyPubEnc = maskKey(displayData.legacyPubEnc);
    if (displayData.d1Key) displayData.d1Key = maskKey(displayData.d1Key);
    if (displayData.d1Secret) displayData.d1Secret = maskKey(displayData.d1Secret);

    // 书签内容由外部链接带入，全部用 DOM API + textContent 构建，避免当作 HTML 解析
    inputDataElement.textContent = '';
    const header = document.createElement('div');
    header.className = 'inputData-header';
    const labelSpan = document.createElement('span');
    labelSpan.className = 'inputData-label';
    labelSpan.textContent = messages.inputDataLabel;
    const pubkeySpan = document.createElement('span');
    pubkeySpan.className = 'inputData-pubkey';
    pubkeySpan.textContent = maskKey(state.G_Input.pubkey);
    const toggle = document.createElement('span');
    toggle.className = 'inputData-toggle';
    toggle.textContent = '▶';
    header.append(labelSpan, pubkeySpan, toggle);
    const details = document.createElement('pre');
    details.className = 'inputData-details';
    details.style.cssText = 'display:none;margin:0.75rem 0 0;white-space:pre-wrap;word-wrap:break-word;';
    details.textContent = JSON.stringify(displayData, null, '\t');
    inputDataElement.append(header, details);

    header.addEventListener('click', () => {
      const open = details.style.display !== 'none';
      details.style.display = open ? 'none' : '';
      toggle.textContent = open ? '▶' : '▼';
    });
    if (jsonObj.salt) {
      showSaltInfo(jsonObj.salt, state);
    }
    if (jsonObj.private) {
      showMaskedPrivkey(jsonObj.private);
      const passphraseSection = document.getElementById("passphraseSection");
      const passphraseContent = document.getElementById("passphraseContent");
      const passphraseSuccess = document.getElementById("passphraseSuccess");
      if (passphraseSection) passphraseSection.style.display = 'none';
      if (passphraseContent) passphraseContent.style.display = 'none';
      if (passphraseSuccess) passphraseSuccess.style.display = 'block';
    } else {
      const passphraseSection = document.getElementById("passphraseSection");
      if (passphraseSection) passphraseSection.style.display = 'block';
    }
    showLegacyUpgrade(ec, state);
    return true;
  }

  return false;
}

// --- Bind Common Buttons ---

export function bindCommonButtons(ec: any, state: AppState) {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      bindDecryptBtn(ec, state);
      bindEncryptBtn(ec, state);
      bindSaveBtn(ec, state);
      bindRestoreBtn(ec, state);
      bindCopyResultBtn();
      bindPlainCopyBtn();
      bindComputePrivkeyBtn(ec, state);
      bindFileRemoveBtn(state);
    });
  } else {
    bindDecryptBtn(ec, state);
    bindEncryptBtn(ec, state);
    bindSaveBtn(ec, state);
    bindRestoreBtn(ec, state);
    bindCopyResultBtn();
    bindPlainCopyBtn();
    bindComputePrivkeyBtn(ec, state);
    bindFileRemoveBtn(state);
  }
}

// --- Build Info ---

export function showBuildInfo() {
  var buildInfoEl = document.getElementById('buildInfo');
  if (buildInfoEl) {
    var buildTime = typeof __BUILD_TIME__ !== 'undefined' ? __BUILD_TIME__ : '';
    var buildMod = typeof __BUILD_MOD__ !== 'undefined' ? __BUILD_MOD__ : '';
    if (buildTime || buildMod) {
      var parts = buildMod.split(/\s+/);
      var mode = parts[0] || '';
      var hash = parts[2] || '';
      buildInfoEl.textContent = `Build:${buildTime} | ${mode} ${hash}`;
    }
  }
}

// --- Squircle ---

export function initSquircle() {
  function applySquircle() {
    Squircle.applyMaskAll('.btn', 30, 5);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', applySquircle);
  } else {
    applySquircle();
  }
}

export function applyComputePrivkeyBtnSquircle() {
  const btn = document.getElementById('computePrivkeyBtn');
  if (btn) {
    Squircle.applyMask(btn, 30, 5);
  }
}
