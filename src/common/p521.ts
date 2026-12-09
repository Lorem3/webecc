// P-521 (secp521r1) ECDH via Web Crypto.
// A new long-term key is a 66-byte P-521 scalar. An old 32-byte X25519 seed
// still expands with HKDF-SHA-512 into a scalar in [1, n-1]. Ephemeral keys
// and new keys are 72 random bytes, reduced the same way.
// Supporting browsers recover 04||X||Y by re-exporting a scalar-only PKCS#8.
// Local scalar multiplication runs only when that import or export fails.

const P521 = (function () {
    const subtle = crypto.subtle;
    const PUB_LEN = 133;
    const SCALAR_LEN = 66;
    const SHARED_LEN = 66;
    // secp521r1 order, field, and base point. a = -3.
    const N = BigInt("0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409");
    const P = (1n << 521n) - 1n;
    const GX = BigInt("0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66");
    const GY = BigInt("0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650");
    const HKDF_SALT = new TextEncoder().encode("webecc-p521-v1");
    const HKDF_INFO = new TextEncoder().encode("scalar");

    function derLen(len: number): Uint8Array {
        if (len < 128) return Uint8Array.of(len);
        if (len < 256) return Uint8Array.of(0x81, len);
        return Uint8Array.of(0x82, (len >> 8) & 0xff, len & 0xff);
    }
    function tlv(tag: number, body: Uint8Array): Uint8Array {
        const len = derLen(body.length);
        const out = new Uint8Array(1 + len.length + body.length);
        out[0] = tag;
        out.set(len, 1);
        out.set(body, 1 + len.length);
        return out;
    }
    function concat(parts: Uint8Array[]): Uint8Array {
        let n = 0;
        for (const p of parts) n += p.length;
        const out = new Uint8Array(n);
        let o = 0;
        for (const p of parts) {
            out.set(p, o);
            o += p.length;
        }
        return out;
    }
    function modP(x: bigint): bigint {
        const r = x % P;
        return r >= 0n ? r : r + P;
    }
    function bytesToBig(bytes: Uint8Array): bigint {
        let k = 0n;
        for (let i = 0; i < bytes.length; i++) k = (k << 8n) | BigInt(bytes[i]);
        return k;
    }
    function bigTo66(n: bigint): Uint8Array {
        const out = new Uint8Array(SCALAR_LEN);
        for (let i = SCALAR_LEN - 1; i >= 0; i--) {
            out[i] = Number(n & 0xffn);
            n >>= 8n;
        }
        return out;
    }
    /** Jacobian double for a = -3. (X:Y:Z) represents (X/Z^2, Y/Z^3). */
    function dbl(X: bigint, Y: bigint, Z: bigint): [bigint, bigint, bigint] {
        const delta = modP(Z * Z);
        const gamma = modP(Y * Y);
        const beta = modP(X * gamma);
        const alpha = modP(3n * modP(X - delta) * modP(X + delta));
        const X3 = modP(alpha * alpha - 8n * beta);
        const Z3 = modP(modP((Y + Z) * (Y + Z)) - gamma - delta);
        const Y3 = modP(alpha * modP(4n * beta - X3) - 8n * modP(gamma * gamma));
        return [X3, Y3, Z3];
    }
    function add(
        X1: bigint, Y1: bigint, Z1: bigint,
        X2: bigint, Y2: bigint, Z2: bigint
    ): [bigint, bigint, bigint] | null {
        const Z1Z1 = modP(Z1 * Z1);
        const Z2Z2 = modP(Z2 * Z2);
        const U1 = modP(X1 * Z2Z2);
        const U2 = modP(X2 * Z1Z1);
        const S1 = modP(Y1 * Z2 * Z2Z2);
        const S2 = modP(Y2 * Z1 * Z1Z1);
        const H = modP(U2 - U1);
        const r = modP(2n * (S2 - S1));
        if (H === 0n) {
            if (r === 0n) return dbl(X1, Y1, Z1);
            return null;
        }
        const HH = modP(H * H);
        const I = modP(4n * HH);
        const J = modP(H * I);
        const V = modP(U1 * I);
        const X3 = modP(r * r - J - 2n * V);
        const Y3 = modP(r * modP(V - X3) - 2n * S1 * J);
        const Z3 = modP(modP(modP((Z1 + Z2) * (Z1 + Z2)) - Z1Z1 - Z2Z2) * H);
        return [X3, Y3, Z3];
    }
    function invP(a: bigint): bigint {
        let result = 1n;
        let base = modP(a);
        let exp = P - 2n;
        while (exp > 0n) {
            if (exp & 1n) result = modP(result * base);
            base = modP(base * base);
            exp >>= 1n;
        }
        return result;
    }
    /** k*G, k in [1, n-1]. */
    function mulG(k: bigint): [bigint, bigint] {
        if (k <= 0n) throw "p521 scalar must be positive";
        let acc: [bigint, bigint, bigint] | null = null;
        let base: [bigint, bigint, bigint] = [GX, GY, 1n];
        while (k > 0n) {
            if (k & 1n) {
                acc = acc ? add(acc[0], acc[1], acc[2], base[0], base[1], base[2]) : base;
                if (!acc) throw "p521 point at infinity";
            }
            base = dbl(base[0], base[1], base[2]);
            k >>= 1n;
        }
        if (!acc || acc[2] === 0n) throw "p521 point at infinity";
        const zinv = invP(acc[2]);
        const zinv2 = modP(zinv * zinv);
        return [modP(acc[0] * zinv2), modP(acc[1] * zinv2 * zinv)];
    }
    let browserPointOk: boolean | null = null;
    let jsPointCount = 0;
    const ALG_ECDH_P521 = Uint8Array.of(
        0x30, 0x10,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23
    );
    function publicPoint(scalar: Uint8Array): Uint8Array {
        jsPointCount++;
        const [x, y] = mulG(bytesToBig(scalar));
        const raw = new Uint8Array(PUB_LEN);
        raw[0] = 0x04;
        raw.set(bigTo66(x), 1);
        raw.set(bigTo66(y), 1 + SCALAR_LEN);
        return raw;
    }
    function toBuffer(bytes: Uint8Array): ArrayBuffer {
        return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    }
    function wipe(buf: ArrayBuffer | Uint8Array): void {
        if (buf instanceof Uint8Array) buf.fill(0);
        else new Uint8Array(buf).fill(0);
    }
    /** PKCS#8 for id-ecPublicKey + secp521r1. point is omitted for a scalar-only key. */
    function pkcs8Ec(scalar: Uint8Array, point: Uint8Array | null): ArrayBuffer {
        if (scalar.length !== SCALAR_LEN) throw "p521 private key must be 66 bytes";
        const parts = [
            Uint8Array.of(0x02, 0x01, 0x01),
            tlv(0x04, scalar),
        ];
        if (point) {
            if (point.length !== PUB_LEN || point[0] !== 0x04) throw "p521 public key must be 133 bytes";
            const bitBody = new Uint8Array(1 + PUB_LEN);
            bitBody.set(point, 1);
            parts.push(tlv(0xa1, tlv(0x03, bitBody)));
        }
        const packed = concat(parts);
        for (const part of parts) part.fill(0);
        const inner = tlv(0x30, packed);
        packed.fill(0);
        const octet = tlv(0x04, inner);
        inner.fill(0);
        const seq = concat([
            Uint8Array.of(0x02, 0x01, 0x00),
            ALG_ECDH_P521,
            octet,
        ]);
        octet.fill(0);
        const info = tlv(0x30, seq);
        seq.fill(0);
        const out = toBuffer(info);
        info.fill(0);
        return out;
    }
    /** BIT STRING of unused-bits 0x00 plus the 133-byte uncompressed point. */
    function parseBrowserPoint(der: Uint8Array): Uint8Array | null {
        const bodyLen = 1 + PUB_LEN;
        for (let i = 0; i + 4 + PUB_LEN <= der.length; i++) {
            if (der[i] !== 0x03 || der[i + 1] !== 0x81 || der[i + 2] !== bodyLen) continue;
            if (der[i + 3] !== 0x00 || der[i + 4] !== 0x04) continue;
            return der.slice(i + 4, i + 4 + PUB_LEN);
        }
        return null;
    }
    async function browserPublicPoint(scalar: Uint8Array): Promise<Uint8Array> {
        const der = pkcs8Ec(scalar, null);
        try {
            const key = await subtle.importKey(
                "pkcs8", der, { name: "ECDH", namedCurve: "P-521" }, true, ["deriveBits"]
            );
            const exported = new Uint8Array(await subtle.exportKey("pkcs8", key));
            try {
                const point = parseBrowserPoint(exported);
                if (!point) throw new Error("p521 pkcs8 export has no public point");
                return point;
            } finally {
                exported.fill(0);
            }
        } finally {
            wipe(der);
        }
    }
    /**
     * PKCS#8 with the public point embedded. Safari rejects a scalar-only import,
     * so this is the fallback after WebCrypto cannot return 04||X||Y.
     */
    function pkcs8Wrap(scalar: Uint8Array): ArrayBuffer {
        return pkcs8Ec(scalar, publicPoint(scalar));
    }

    function reduceToScalar(material: Uint8Array): Uint8Array {
        let d = 0n;
        for (let i = 0; i < material.length; i++) d = (d << 8n) | BigInt(material[i]);
        d = (d % (N - 1n)) + 1n;
        const out = new Uint8Array(SCALAR_LEN);
        for (let i = SCALAR_LEN - 1; i >= 0; i--) {
            out[i] = Number(d & 0xffn);
            d >>= 8n;
        }
        return out;
    }

    async function publicFromScalar(scalar: Uint8Array): Promise<Uint8Array> {
        if (browserPointOk !== false) {
            try {
                const point = await browserPublicPoint(scalar);
                browserPointOk = true;
                return point;
            } catch {
                if (browserPointOk !== true) browserPointOk = false;
            }
        }
        return publicPoint(scalar);
    }
    async function importPrivate(scalar: Uint8Array): Promise<CryptoKey> {
        if (browserPointOk !== false) {
            const der = pkcs8Ec(scalar, null);
            try {
                const key = await subtle.importKey(
                    "pkcs8", der, { name: "ECDH", namedCurve: "P-521" }, false, ["deriveBits"]
                );
                browserPointOk = true;
                return key;
            } catch (e) {
                if (browserPointOk === true) throw e;
                browserPointOk = false;
            } finally {
                wipe(der);
            }
        }
        const der = pkcs8Wrap(scalar);
        try {
            return await subtle.importKey(
                "pkcs8", der, { name: "ECDH", namedCurve: "P-521" }, false, ["deriveBits"]
            );
        } finally {
            wipe(der);
        }
    }
    function takeJsPointCount(): number {
        const n = jsPointCount;
        jsPointCount = 0;
        return n;
    }

    async function keyPairFromX25519Private(priv32: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }> {
        if (priv32.length !== 32) throw "x25519 private key must be 32 bytes";
        const ikm = await subtle.importKey("raw", priv32, "HKDF", false, ["deriveBits"]);
        const bits = await subtle.deriveBits({
            name: "HKDF",
            hash: "SHA-512",
            salt: HKDF_SALT,
            info: HKDF_INFO,
        }, ikm, 72 * 8);
        const material = new Uint8Array(bits);
        try {
            const scalar = reduceToScalar(material);
            const pub = await publicFromScalar(scalar);
            return { public: pub, scalar };
        } finally {
            material.fill(0);
        }
    }

    /** Already-reduced scalar. The returned scalar is a copy. */
    async function keyPairFromScalar(scalar: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }> {
        if (scalar.length !== SCALAR_LEN) throw "p521 private key must be 66 bytes";
        // 导入的标量必须在 [1, n-1]；不静默归约成另一个密钥
        const k = bytesToBig(scalar);
        if (k === 0n || k >= N) throw "p521 private key scalar out of range";
        const copy = scalar.slice();
        const pub = await publicFromScalar(copy);
        return { public: pub, scalar: copy };
    }

    /** 72-byte seed, reduced into [1, n-1]. Used for new passphrase bookmarks. */
    async function keyPairFromMaterial(material: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }> {
        if (material.length !== 72) throw "p521 seed must be 72 bytes";
        const scalar = reduceToScalar(material);
        material.fill(0);
        const pub = await publicFromScalar(scalar);
        return { public: pub, scalar };
    }

    async function generateEphemeral(): Promise<{ public: Uint8Array; scalar: Uint8Array }> {
        const material = crypto.getRandomValues(new Uint8Array(72));
        const scalar = reduceToScalar(material);
        material.fill(0);
        const pub = await publicFromScalar(scalar);
        return { public: pub, scalar };
    }

    async function generateKeyPair(): Promise<{ public: Uint8Array; scalar: Uint8Array }> {
        return generateEphemeral();
    }

    async function sharedKey(scalar: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
        if (publicKey.length !== PUB_LEN || publicKey[0] !== 0x04) throw "p521 public key must be 133 bytes";
        const priv = await importPrivate(scalar);
        const pub = await subtle.importKey(
            "raw", publicKey, { name: "ECDH", namedCurve: "P-521" }, true, []
        );
        // 528 is the field size rounded up to a byte multiple. Both 521 and 528 yield 66 bytes.
        const bits = await subtle.deriveBits({ name: "ECDH", public: pub }, priv, 528);
        const shared = new Uint8Array(bits);
        if (shared.length !== SHARED_LEN) throw "p521 shared secret length";
        return shared;
    }

    return {
        PUB_LEN, SHARED_LEN, keyPairFromX25519Private, keyPairFromScalar, keyPairFromMaterial,
        generateEphemeral, generateKeyPair, sharedKey,
        localPublicPoint: publicPoint, browserPublicPoint, takeJsPointCount,
    };
})();
