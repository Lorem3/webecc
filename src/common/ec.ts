
declare const P521: {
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
        // 旧格式 byte0=4(gzip+blake) / 5(raw+blake)，bit3=0
        // 新格式 bit3=1,bit2=1,bit1=0,bit0=0压缩/1不压缩
        let isNew = useSha || (byte0 !== 4 && byte0 !== 5)
        if (isNew && (byte0 & 0x06) !== 0x04) {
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
        if (ivLen !== 12 && ivLen !== 16) throw "invalid iv length"
        if (macLen !== 32) throw "invalid mac length"
        if (pubLen !== 32 && pubLen !== 133) throw "invalid pubkey length"
        if (!useSha && pubLen !== 32) throw "invalid pubkey length"
        if (data.length < 8 + ivLen + macLen + pubLen) throw "data too short"

        let iv = data.subarray(8, 8 + ivLen)
        let macStart = 8 + ivLen
        let mac = data.subarray(macStart, macStart + macLen);
        let pubStart = macStart + macLen
        let tmpPub = data.subarray(pubStart, pubStart + pubLen);
        let enc = data.subarray(pubStart + pubLen)
        let hash64 = await this.dhHash(privateKey, tmpPub, format);

        let macData = new Uint8Array(iv.length + tmpPub.length + enc.length)
        macData.set(iv,0)
        macData.set(tmpPub,iv.length)
        macData.set(enc,iv.length + tmpPub.length)

        let mac2:Uint8Array
        if (format == 1) {
            mac2 = await this.hmacSha512(hash64.subarray(32,64),macData)
        } else {
            let b2b = blake2b.blake2bInit(32,hash64.subarray(32,64))
            blake2b.blake2bUpdate(b2b,macData)
            mac2 = blake2b.blake2bFinal(b2b)
        }
        // 恒定时间比较：比完全部字节再判定
        let macDiff = 0
        for (let i = 0; i < 32; i++) {
            macDiff |= mac[i] ^ mac2[i]
        }
        if (macDiff !== 0) {
            throw "MAC NOT FIT"
        }


        let dec: Uint8Array
        if (ivLen === 12) {
            dec = await this.aesGcmDecrypt(hash64.subarray(0,32),iv,enc);
        } else {
            dec = await this.aesDecrypt(hash64.subarray(0,32),iv,enc);
        }

        if (type == 4) {

            return  await this.zlib.ungzip(dec)
        }

        return dec
    }

    private async hashDH(dh:Uint8Array,pub1:Uint8Array,pub2:Uint8Array,dh64:Uint8Array,format:0|1 = 0){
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

        let r:Uint8Array
        if (format == 1) {
            r = await this.sha512(shared)
        } else {
            let b2b = blake2b.blake2bInit(64);
            blake2b.blake2bUpdate(b2b,shared)
            r = blake2b.blake2bFinal(b2b)
        }
        r.forEach((e,i)=>{dh64[i] = e});
        shared.fill(0);
        r.fill(0);
    }
    private async dhHash(privateKey:Uint8Array, tmpPub:Uint8Array, format:0|1): Promise<Uint8Array> {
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
        await this.hashDH(dh, selfPub, tmpPub, hash64, format);
        dh.fill(0);
        return hash64;
    }
    async encrypt(pubBase64:string,data:Uint8Array,zipFirst:boolean = true,format:0|1 = 1){
        if (zipFirst) {
            let zipdata = await this.zlib.gzip(data)
            return this._encrypt(pubBase64,zipdata,true,format)

        }else{
            return this._encrypt(pubBase64,data,false,format)
        }

    }

    private async _encrypt(pubBase64:string,data:Uint8Array,isZipData:boolean = true,format:0|1 = 1){
        let pubKey = base64js.toByteArray(pubBase64);
        if (pubKey.length != 133 || pubKey[0] !== 0x04) {
            throw "pubkey must be P-521"
        }
        let kp = await P521.generateEphemeral();
        let dh = await P521.sharedKey(kp.scalar, pubKey);

        let hash2 = new Uint8Array(64);
        await this.hashDH(dh,pubKey,kp.public,hash2,format)
        kp.scalar.fill(0)
        dh.fill(0)

        let key = hash2.subarray(0,32)
        let iv = await crypto.getRandomValues(new Uint8Array(16))
        let enc = await this.aesEncrypt(key,iv,data)
        var tmpPub = kp.public

        let macData = new Uint8Array(iv.length + tmpPub.length + enc.length)
        macData.set(iv,0)
        macData.set(tmpPub,iv.length)
        macData.set(enc,iv.length + tmpPub.length)

        let mac:Uint8Array
        if (format == 1) {
            mac = await this.hmacSha512(hash2.subarray(32,64),macData)
        } else {
            let b2b = blake2b.blake2bInit(32,hash2.subarray(32,64)) as Blake2b
            blake2b.blake2bUpdate(b2b,macData)
            mac = blake2b.blake2bFinal(b2b)
        }

        let result = new Uint8Array(8 + mac.length + iv.length + tmpPub.length + enc.length )
        result[0]= format ? (0x04 | (isZipData ? 0 : 0x01) | 0x08) : (isZipData ? 4 : 5);
        result[1]= 0
        result[2]= 16;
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
    async aesEncrypt(key:Uint8Array,iv:Uint8Array,data:Uint8Array):Promise<Uint8Array>{
        let p = {
            name:'AES-CBC',
            iv:iv,
            length:256
        } as AesKeyAlgorithm
        let keyObj = await subtle.importKey('raw',key,p,false,['encrypt']);
        return new  Uint8Array(await subtle.encrypt(p,keyObj,data));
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