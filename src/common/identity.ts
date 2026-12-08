// Bookmark identity helpers.
// New records: HMAC key is the bookmark salt. Old dot-prefix records keep the X25519 pubkey.
// That pubkey is stored as AES-256-GCM under HKDF(private key, salt, "legacypub").

const textEncoder = new TextEncoder();
const LEGACY_INFO = "legacypub";

export function pubkeyFolderName(pubkey: string): string {
  const safe = pubkey.replace(/[+/=]/g, (m) => (m === "+" ? "-" : m === "/" ? "_" : ""));
  return "P-" + safe.slice(0, 13);
}

const DRIVE_FOLDER_LABEL = "drive-folder";

export interface DriveBookmark {
  pubkey?: string;
  salt?: string;
  legacyPub?: string;
  /** 旧书签里可能残留的文件夹名。只作为改名来源，新书签不再写入。 */
  driveFolder?: string;
  driveFrom?: string;
}

/** 转换后才写入书签。旧公钥密文和旧 D1 索引都在这一层，不摊在顶层。 */
export interface LegacyBookmark {
  pubEnc?: string;
  d1Key?: string;
  d1Secret?: string;
}

/** 读 legacy 对象。旧书签如果还把这些字段摊在顶层，仍然认。 */
export function legacyRecord(input?: {
  legacy?: LegacyBookmark;
  legacyPubEnc?: string;
  d1Key?: string;
  d1Secret?: string;
} | null): LegacyBookmark {
  const nested = input?.legacy;
  return {
    pubEnc: nested?.pubEnc || input?.legacyPubEnc,
    d1Key: nested?.d1Key || input?.d1Key,
    d1Secret: nested?.d1Secret || input?.d1Secret,
  };
}

/** PRK = HMAC-SHA512(salt, salt)，文件夹名 = D- + base64url(HMAC(PRK, "drive-folder") 前 16 字节)。 */
export async function saltDriveFolder(salt: string): Promise<string> {
  const prkKey = await crypto.subtle.importKey(
    "raw", textEncoder.encode(salt),
    { name: "HMAC", hash: "SHA-512" }, false, ["sign"]
  );
  const prk = new Uint8Array(await crypto.subtle.sign("HMAC", prkKey, textEncoder.encode(salt)));
  const keyKey = await crypto.subtle.importKey(
    "raw", prk, { name: "HMAC", hash: "SHA-512" }, false, ["sign"]
  );
  const full = new Uint8Array(await crypto.subtle.sign("HMAC", keyKey, textEncoder.encode(DRIVE_FOLDER_LABEL)));
  const b64 = bytesToB64(full.slice(0, 16)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  return "D-" + b64;
}

/** 列表和保存用的文件夹。25519 书签在切换前仍用 P- 名字。 */
export async function driveFolderName(input?: DriveBookmark | null): Promise<string> {
  if (!input?.pubkey) return "";
  if (isX25519Pub(input.pubkey)) return pubkeyFolderName(input.legacyPub || input.pubkey);
  if (input.salt) return saltDriveFolder(input.salt);
  return pubkeyFolderName(input.pubkey);
}

/** 要改到 salt 文件夹上的旧名字。extraPub 用于切换时的 25519 公钥。 */
export function driveSources(input: DriveBookmark, extraPub?: string): string[] {
  const sources = new Set<string>();
  const addPub = (pub?: string) => {
    if (pub) sources.add(pubkeyFolderName(pub));
  };
  addPub(extraPub);
  if (input.legacyPub) addPub(input.legacyPub);
  if (input.pubkey && !isX25519Pub(input.pubkey)) addPub(input.pubkey);
  if (input.driveFolder) sources.add(input.driveFolder);
  if (input.driveFrom) sources.add(input.driveFrom);
  return [...sources];
}

export async function renameOntoSaltFolder(
  input: DriveBookmark,
  rename: (from: string, to: string) => Promise<void>,
  extraPub?: string,
): Promise<void> {
  if (!input.salt) return;
  const to = await saltDriveFolder(input.salt);
  for (const from of driveSources(input, extraPub)) {
    if (!from || from === to) continue;
    await rename(from, to);
  }
}

export function isX25519Pub(b64: string): boolean {
  try {
    return b64ToBytes(b64).length === 32;
  } catch {
    return false;
  }
}

/** Second byte '.' is the old wrap. ':' is the salt wrap. */
export function wrapUsesSalt(payload: string | Uint8Array): boolean {
  if (typeof payload === "string") return payload.length >= 2 && payload.charCodeAt(1) === 0x3a;
  return payload.length >= 2 && payload[1] === 0x3a;
}

export function layerIdentity(payload: string | Uint8Array, salt: string, legacyPub?: string): string {
  if (wrapUsesSalt(payload)) return salt;
  if (!legacyPub) throw new Error("legacy");
  return legacyPub;
}

export async function sealLegacyPub(priv32: Uint8Array, salt: string, oldPubkey: string): Promise<string> {
  const aesKey = await legacyAesKey(priv32, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: textEncoder.encode(LEGACY_INFO + "|" + salt) },
    aesKey,
    textEncoder.encode(oldPubkey)
  ));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return bytesToB64(out);
}

export async function openLegacyPub(priv32: Uint8Array, salt: string, blob: string): Promise<string> {
  const raw = b64ToBytes(blob);
  if (raw.length < 12 + 16) throw new Error("legacy blob");
  const aesKey = await legacyAesKey(priv32, salt);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: raw.slice(0, 12), additionalData: textEncoder.encode(LEGACY_INFO + "|" + salt) },
    aesKey,
    raw.slice(12)
  );
  return new TextDecoder().decode(plain);
}

export async function mergedHistory<T extends { timeString: string }>(
  fetchList: (identity: string) => Promise<T[]>,
  salt: string,
  legacyPub?: string,
  /** 转换后的书签已存旧索引 key。有它就直接拉这个索引，不再用公钥重算。 */
  directLegacy?: { key: string; fetch: (key: string) => Promise<T[]> },
): Promise<(T & { indexId: string; directKey?: boolean })[]> {
  const out: (T & { indexId: string; directKey?: boolean })[] = [];
  let saltErr: unknown;
  let legacyErr: unknown;
  const directKey = directLegacy?.key || "";
  try {
    for (const item of await fetchList(salt)) out.push({ ...item, indexId: salt, directKey: false });
  } catch (e) { saltErr = e; }
  if (directKey) {
    try {
      for (const item of await directLegacy!.fetch(directKey)) {
        out.push({ ...item, indexId: directKey, directKey: true });
      }
    } catch (e) { legacyErr = e; }
  } else if (legacyPub) {
    try {
      for (const item of await fetchList(legacyPub)) out.push({ ...item, indexId: legacyPub, directKey: false });
    } catch (e) { legacyErr = e; }
  }
  const triedLegacy = !!directKey || !!legacyPub;
  if (out.length === 0 && saltErr && (!triedLegacy || legacyErr)) throw saltErr;
  out.sort((a, b) => (a.timeString < b.timeString ? 1 : a.timeString > b.timeString ? -1 : 0));
  return out;
}

async function legacyAesKey(priv32: Uint8Array, salt: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(priv32), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "HKDF",
    hash: "SHA-512",
    salt: textEncoder.encode(salt),
    info: textEncoder.encode(LEGACY_INFO),
  }, ikm, 256);
  return crypto.subtle.importKey("raw", new Uint8Array(bits), "AES-GCM", false, ["encrypt", "decrypt"]);
}

function bytesToB64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
