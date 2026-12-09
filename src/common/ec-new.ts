
declare const P521: {
    PUB_LEN: number
    keyPairFromX25519Private(priv32: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }>
    keyPairFromScalar(scalar: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }>
    keyPairFromMaterial(material: Uint8Array): Promise<{ public: Uint8Array; scalar: Uint8Array }>
    generateEphemeral(): Promise<{ public: Uint8Array; scalar: Uint8Array }>
    generateKeyPair(): Promise<{ public: Uint8Array; scalar: Uint8Array }>
    sharedKey(scalar: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array>
}

const ECC = (function () {

var subtle = crypto.subtle

class GZip{
    async gzip(inputarr:Uint8Array){

         // 创建包含输入数据的可读流
        const inputStream = new ReadableStream({
            start(controller) {
            controller.enqueue(inputarr);
            controller.close();
            }
        });
        const gzs = new CompressionStream('gzip');
        const compressedStream = inputStream.pipeThrough(gzs);

        const reader = compressedStream.getReader();
        let chunks: Uint8Array[] = [];
        console.log(inputarr.length)
        while (true) {
            try {
                const { done, value } = await reader.read();
                console.log(value?.length)
                if (done) break;
                if (value !== undefined) chunks.push(value);
            } catch (error) {
                console.log(error)
                break
            }
        }

        let len = chunks.reduce((s,t)=> s + t.length,0)

        var gzip = new Uint8Array(len)
        var idx = 0;
        chunks.forEach(bytes=>{
            bytes.forEach((v)=>{
                gzip[idx ++] = v
            })
        })

        return gzip
    }
    async ungzip(inputarr:Uint8Array){

         // 创建包含输入数据的可读流
        const inputStream = new ReadableStream({
            start(controller) {
            controller.enqueue(inputarr);
            controller.close();
            }
        });
        const gzs = new DecompressionStream('gzip');
        const compressedStream = inputStream.pipeThrough(gzs);

        const reader = compressedStream.getReader();
        let chunks: Uint8Array[] = [];
        while (true) {
            try {
                const { done, value } = await reader.read();
                if (done) break;
                if (value !== undefined) chunks.push(value);
            } catch (error) {
                console.log(error)
                break
            }
        }

        let len = chunks.reduce((s,t)=> s + t.length,0)
        var plain  = new Uint8Array(len)
        var idx = 0;
        chunks.forEach(bytes=>{
            bytes.forEach((v)=>{
                plain[idx ++] = v
            })
        })

        return plain
    }

}

class EC{
    zlib :GZip
    constructor(){
        this.zlib = new GZip

    }

    toHex(arr:Uint8Array){
        let strArr = []  as  string[]
        arr.forEach(e=>{let s = e.toString(16) ;strArr.push(s.length == 1 ? '0' + s : s)})
        return strArr.join("")
    }
    async genRandomKeyBuffer(length:number = 32):Promise<Uint8Array>{
        let p = {
            name:'HMAC',
            hash:'SHA-512',
            length:256
        }
        let keyObj = await subtle.generateKey(p,true,['sign']) as  CryptoKey
        let keyBf = await subtle.exportKey('raw',keyObj);
        keyObj = await subtle.importKey('raw',keyBf,'PBKDF2',false,['deriveKey'])

        let salt = crypto.getRandomValues(new Uint8Array(64));
        let pbkdf2 = {
            name:"PBKDF2",
            hash:"SHA-512",
            iterations:10,
            salt:  salt.buffer
        }
        let dk = {
            name: "HMAC",
            hash: "SHA-512",
            length:length * 8,
        }
        let result  = await subtle.deriveKey(pbkdf2,keyObj,dk,true,['sign']);

        return new Uint8Array(await subtle.exportKey('raw',result))
    }

    base64Encode(arr:Uint8Array,urlsafe = 0, firstLineLess = 0):string{
        let r = base64js.fromByteArray(arr,76,firstLineLess)
        if (urlsafe) {
            r = r.replace(/\+/g, '-')
            r = r.replace(/\//g, '_')
            r = r.replace(/=/g, '')
        }
        return r
    }
    base64Decode(str:string,urlsafe = 0):Uint8Array{
        if (urlsafe) {
            str = str.replace(/-/g, '+')
            str = str.replace(/_/g, '/')
            str = str.replace(/=/g, '')
        }
        return base64js.toByteArray(str)
    }
    packP521(p521: { public: Uint8Array; scalar: Uint8Array }) {
        const out = {
            public: base64js.fromByteArray(p521.public),
            publicX25519: "",
            private: base64js.fromByteArray(p521.scalar),
        };
        p521.scalar.fill(0);
        return out;
    }
    /** 32 bytes keeps the old X25519 key. 66 bytes is a P-521 scalar. 72 bytes is reduced into one. */
    async keyPairFromSeed(seed: Uint8Array): Promise<{private:string,public:string,publicX25519:string}> {
        if (seed.length === 72) {
            const p521 = await P521.keyPairFromMaterial(seed);
            seed.fill(0);
            return this.packP521(p521);
        }
        const saved = base64js.fromByteArray(seed);
        seed.fill(0);
        return this.generateNewKeyPair(saved);
    }
    async generateNewKeyPair(seckey ?:string): Promise<{private:string,public:string,publicX25519:string}>{
        if (!seckey) {
            return this.packP521(await P521.generateKeyPair());
        }
        const raw = this.base64Decode(seckey);
        try {
            if (raw.length === 66) return this.packP521(await P521.keyPairFromScalar(raw));
            if (raw.length !== 32) throw "private key length must be 32 or 66";
            const kp = await X25519.generateKeyPair(raw);
            const p521 = await P521.keyPairFromX25519Private(kp.private);
            const out = {
                public: base64js.fromByteArray(p521.public),
                publicX25519: base64js.fromByteArray(kp.public),
                private: base64js.fromByteArray(kp.private),
            };
            p521.scalar.fill(0);
            return out;
        } finally {
            raw.fill(0);
        }
    }
    pubKind(b64:string): "x25519" | "p521" {
        let b = this.base64Decode(b64);
        if (b.length === 32) return "x25519";
        if (b.length === 133 && b[0] === 0x04) return "p521";
        throw "pubkey length error";
    }
    bookmarkMatches(kp:{public:string, publicX25519:string}, bookmark:string): boolean {
        return this.pubKind(bookmark) === "x25519" ? kp.publicX25519 === bookmark : kp.public === bookmark;
    }
    async decrypt(privateKeyB64:string,data:Uint8Array){
        let byte0 = data[0]
        let useSha = (byte0 & 0x08) !== 0  // bit3: SHA-512 vs Blake2b

        // ec-new 仅支持新格式（bit3=1）
        if (!useSha && (byte0 === 4 || byte0 === 5)) {
            throw "老格式不支持，请使用 legacy 版本"
        }

        let isNew = useSha || (byte0 !== 4 && byte0 !== 5)
        if (isNew && (byte0 & 0x04) !== 0x04) {
            throw "data format not support"
        }

        let isZip  = useSha ? ((byte0 & 0x01) === 0) : (byte0 === 4)
        let format:0|1 = useSha ? 1 : 0
        let type = isNew ? (isZip ? 4 : 5) : byte0

        if (data.length < 8) {
            throw "data too short"
        }
        let privateKey = base64js.toByteArray(privateKeyB64);
        if (privateKey.length !== 32 && privateKey.length !== 66) {
            throw "privateKey length must be 32 or 66"
        }

        let ivLen = data[2] | (data[3] << 8)
        let macLen = data[4] | (data[5] << 8)
        let pubLen = data[6] | (data[7] << 8)
        if (ivLen !== 12 && ivLen !== 16) {
            throw "invalid iv length"
        }
        if (macLen !== 32) {
            throw "invalid mac length"
        }
        // 32 = X25519，133 = P-521 未压缩点。旧密文继续走 25519。
        if (pubLen !== 32 && pubLen !== 133) {
            throw "invalid pubkey length"
        }
        if (data.length < 8 + ivLen + macLen + pubLen) {
            throw "data too short"
        }

        let iv = data.subarray(8, 8 + ivLen)
        let macStart = 8 + ivLen
        let mac = data.subarray(macStart, macStart + macLen);
        let pubStart = macStart + macLen
        let tmpPub = data.subarray(pubStart, pubStart + pubLen);
        let enc = data.subarray(pubStart + pubLen)
        let hash64 = await this.dhHash(privateKey, tmpPub);

        let macData = new Uint8Array(iv.length + tmpPub.length + enc.length)
        macData.set(iv,0)
        macData.set(tmpPub,iv.length)
        macData.set(enc,iv.length + tmpPub.length)

        let mac2:Uint8Array
        mac2 = await this.hmacSha512(hash64.subarray(32,64),macData)

        // 恒定时间比较：比完全部字节再判定
        let macDiff = 0
        for (let i = 0; i < 32; i++) {
            macDiff |= mac[i] ^ mac2[i]
        }
        if (macDiff !== 0) {
            throw "MAC NOT FIT"
        }

        // 根据 header IV 长度决定 AES 模式：12=GCM, 16=CBC
        let aesKey = hash64.subarray(0,32)
        let dec:Uint8Array
        if (ivLen === 16) {
            dec = await this.aesDecrypt(aesKey,iv,enc)
        } else {
            dec = await this.aesGcmDecrypt(aesKey,iv,enc)
        }

        if (type == 4) {

            return  await this.zlib.ungzip(dec)
        }

        return dec
    }

    /** 32 字节共享密钥 + 两把 32 字节公钥时，字节布局与原来的 96 字节 hashDH 相同。 */
    private async hashDH(dh:Uint8Array,pub1:Uint8Array,pub2:Uint8Array,dh64:Uint8Array){
        if (pub1.length !== pub2.length) throw "pubkey length error";
        let shared = new Uint8Array(dh.length + pub1.length + pub2.length)
        shared.set(dh, 0)
        let flag = 0;
        for (let i = pub1.length - 1; i >= 0; --i) {
            const element = pub1[i];
            const element2 = pub2[i];
            if (element < element2) {
                flag = -1;
                break;
            }else if(element > element2){
                flag = 1;
                break;
            }
        }
        if (flag == -1) {
            shared.set(pub1, dh.length)
            shared.set(pub2, dh.length + pub1.length)
        }else{
            shared.set(pub2, dh.length)
            shared.set(pub1, dh.length + pub1.length)
        }

        let r = await this.sha512(shared)
        r.forEach((e,i)=>{dh64[i] = e});
        shared.fill(0);
        r.fill(0);
    }
    private async dhHash(privateKey:Uint8Array, tmpPub:Uint8Array): Promise<Uint8Array> {
        let dh: Uint8Array
        let selfPub: Uint8Array
        if (tmpPub.length === 32) {
            if (privateKey.length !== 32) throw "x25519 decrypt needs a 32-byte private key"
            dh = await X25519.sharedKey(privateKey, tmpPub)
            selfPub = (await X25519.generateKeyPair(privateKey)).public
        } else if (tmpPub.length === 133 && tmpPub[0] === 0x04) {
            const kp = privateKey.length === 66
                ? await P521.keyPairFromScalar(privateKey)
                : await P521.keyPairFromX25519Private(privateKey)
            dh = await P521.sharedKey(kp.scalar, tmpPub)
            selfPub = kp.public
            kp.scalar.fill(0)
        } else {
            throw "invalid pubkey length"
        }
        let hash64 = new Uint8Array(64);
        await this.hashDH(dh, selfPub, tmpPub, hash64);
        dh.fill(0);
        return hash64;
    }
    async encrypt(pubBase64:string,data:Uint8Array,zipFirst:boolean = true){
        if (zipFirst) {
            let zipdata = await this.zlib.gzip(data)
            return this._encrypt(pubBase64,zipdata,true)

        }else{
            return this._encrypt(pubBase64,data,false)
        }

    }

    /** ECDH 派生流密钥（与现有 hashDH 相同），24 字节 XChaCha20-Poly1305 IV 之后再组 MAC */
    async deriveEcdhStreamKeys(pubBase64: string): Promise<{ streamKey: Uint8Array, tmpPub: Uint8Array, macKey: Uint8Array }> {
        let pubKey = base64js.toByteArray(pubBase64);
        if (pubKey.length != 133 || pubKey[0] !== 0x04) throw "pubkey must be P-521";
        let kp = await P521.generateEphemeral();
        let dh = await P521.sharedKey(kp.scalar, pubKey);
        let hash2 = new Uint8Array(64);
        await this.hashDH(dh, pubKey, kp.public, hash2);
        kp.scalar.fill(0);
        dh.fill(0);
        return {
            streamKey: hash2.subarray(0, 32).slice(),
            macKey: hash2.subarray(32, 64).slice(),
            tmpPub: kp.public,
        };
    }

    async assembleEcdhStreamHead(streamIv: Uint8Array, tmpPub: Uint8Array, macKey: Uint8Array, isZip: boolean = false): Promise<Uint8Array> {
        if (streamIv.length !== 24) throw "stream iv must be 24 bytes";
        if (tmpPub.length !== 32 && tmpPub.length !== 133) throw "tmpPub length error";
        let macData = new Uint8Array(streamIv.length + tmpPub.length);
        macData.set(streamIv, 0);
        macData.set(tmpPub, streamIv.length);
        let mac = await this.hmacSha512(macKey, macData);
        // 8 + 24 IV + 32 MAC + tmpPub。25519 为 96 字节，P-521 为 197 字节。
        // 0x0E = 流式+gzip(bit0=0)，0x0F = 流式+raw(bit0=1)
        let head = new Uint8Array(8 + 24 + 32 + tmpPub.length);
        head[0] = 0x0E | (isZip ? 0 : 0x01);
        head[1] = 0;
        head[2] = 24; head[3] = 0;
        head[4] = 32; head[5] = 0;
        head[6] = tmpPub.length & 0xff; head[7] = (tmpPub.length >> 8) & 0xff;
        head.set(streamIv, 8);
        head.set(mac, 32);
        head.set(tmpPub, 64);
        return head;
    }

    async openEcdhStreamHead(privateKeyB64: string, head: Uint8Array): Promise<{ streamKey: Uint8Array, ssHeader: Uint8Array, isZip: boolean }> {
        if (head.length < 8) throw "stream head too short";
        // 仅允许 0x0E(gzip) / 0x0F(raw)
        if ((head[0] & ~0x01) !== 0x0E) throw "data format not support";
        let isZip = (head[0] & 0x01) === 0;
        let ivLen = head[2] | (head[3] << 8);
        let macLen = head[4] | (head[5] << 8);
        let pubLen = head[6] | (head[7] << 8);
        if (ivLen !== 24 || macLen !== 32 || (pubLen !== 32 && pubLen !== 133)) throw "invalid stream head lengths";
        if (head.length < 8 + ivLen + macLen + pubLen) throw "stream head too short";

        let privateKey = base64js.toByteArray(privateKeyB64);
        if (privateKey.length !== 32 && privateKey.length !== 66) throw "privateKey length must be 32 or 66";

        let ssHeader = head.subarray(8, 8 + ivLen);
        let mac = head.subarray(8 + ivLen, 8 + ivLen + macLen);
        let tmpPub = head.subarray(8 + ivLen + macLen, 8 + ivLen + macLen + pubLen);

        let hash64 = await this.dhHash(privateKey, tmpPub);

        let macData = new Uint8Array(ssHeader.length + tmpPub.length);
        macData.set(ssHeader, 0);
        macData.set(tmpPub, ssHeader.length);
        let mac2 = await this.hmacSha512(hash64.subarray(32, 64), macData);
        // 恒定时间比较：比完全部字节再判定
        let macDiff = 0;
        for (let i = 0; i < 32; i++) {
            macDiff |= mac[i] ^ mac2[i];
        }
        if (macDiff !== 0) throw "MAC NOT FIT";
        return { streamKey: hash64.subarray(0, 32).slice(), ssHeader: ssHeader.slice(), isZip };
    }

    private async _encrypt(pubBase64:string,data:Uint8Array,isZipData:boolean = true){
        let pubKey = base64js.toByteArray(pubBase64);
        if (pubKey.length != 133 || pubKey[0] !== 0x04) {
            throw "pubkey must be P-521"
        }
        let kp = await P521.generateEphemeral();
        let dh = await P521.sharedKey(kp.scalar, pubKey);

        let hash2 = new Uint8Array(64);
        await this.hashDH(dh,pubKey,kp.public,hash2)
        kp.scalar.fill(0)
        dh.fill(0)

        let key = hash2.subarray(0,32)
        let iv = await crypto.getRandomValues(new Uint8Array(12))
        let enc = await this.aesGcmEncrypt(key,iv,data)
        var tmpPub = kp.public

        let macData = new Uint8Array(iv.length + tmpPub.length + enc.length)
        macData.set(iv,0)
        macData.set(tmpPub,iv.length)
        macData.set(enc,iv.length + tmpPub.length)

        let mac:Uint8Array
        mac = await this.hmacSha512(hash2.subarray(32,64),macData)

        let result = new Uint8Array(8 + mac.length + iv.length + tmpPub.length + enc.length )
        result[0]= (0x04 | (isZipData ? 0 : 0x01) | 0x08)
        result[1]= 0
        result[2]= 12;
        result[3]= 0;
        result[4]= 32;
        result[5]= 0;
        result[6]= tmpPub.length & 0xff;
        result[7]= (tmpPub.length >> 8) & 0xff;


        let start = 8;
        result.set(iv,start)
        start += iv.length;
        result.set(mac,start)
        start += mac.length
        result.set(tmpPub,start)
        start += tmpPub.length
        result.set(enc,start)

        return result
    }

    async aesDecrypt(key:Uint8Array,iv:Uint8Array,data:Uint8Array):Promise<Uint8Array>{
        let p = {
            name:'AES-CBC',
            iv:iv,
        }
        let keyObj = await subtle.importKey('raw',key,'AES-CBC',false,['decrypt']);

        return  new Uint8Array(await subtle.decrypt(p,keyObj,data));
    }
    async aesGcmDecrypt(key:Uint8Array,iv:Uint8Array,data:Uint8Array):Promise<Uint8Array>{
        let keyObj = await subtle.importKey('raw',key,'AES-GCM',false,['decrypt']);
        return new Uint8Array(await subtle.decrypt({name:'AES-GCM',iv},keyObj,data));
    }
    async aesGcmEncrypt(key:Uint8Array,iv:Uint8Array,data:Uint8Array):Promise<Uint8Array>{
        let keyObj = await subtle.importKey('raw',key,'AES-GCM',false,['encrypt']);
        return new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv,length:256},keyObj,data));
    }

    private async hmacSha512(key:Uint8Array,data:Uint8Array):Promise<Uint8Array>{
        let keyObj = await subtle.importKey(
            'raw',key,{name:'HMAC',hash:'SHA-512'},false,['sign']
        );
        let sig = await subtle.sign('HMAC',keyObj,data);
        return new Uint8Array(sig).subarray(0,32);
    }
    private async sha512(data:Uint8Array):Promise<Uint8Array>{
        let hash = await subtle.digest('SHA-512',data);
        return new Uint8Array(hash);
    }
}

async function initEC(){
    // await init();
    return new EC()
}

    return { initEC };
})();
