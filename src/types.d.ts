
declare const base64js :{
    toByteArray :(b64:string)=>Uint8Array,
    fromByteArray : (arr:Uint8Array,lineBreak?:number,firstLineLess?:number)=>string
}


 



declare interface ZLIB {
    gzip(s:Uint8Array):Uint8Array
    ungzip(s:Uint8Array):Uint8Array
}

 

declare const ECC:{
    initEC:()=> Promise<EC>
}


declare function init():void

declare interface  EC{
    genRandomKeyBuffer(): Promise<Uint8Array>
    encrypt(pubBase64:string,data:Uint8Array,zipFirst ?:boolean,format?:0|1):Promise<Uint8Array>
    decrypt(privateKeyB64:string,data:Uint8Array):Promise<Uint8Array>
    generateNewKeyPair(seckey ?:string): Promise<{private:string,public:string,publicX25519:string}>
    keyPairFromSeed(seed:Uint8Array): Promise<{private:string,public:string,publicX25519:string}>
    pubKind(pubBase64:string): "x25519" | "p521"
    bookmarkMatches(kp:{public:string, publicX25519:string}, bookmark:string): boolean

    base64Encode(arr:Uint8Array,urlsafe?:1|0,firstLineLess?:number):string
    base64Decode(str:string,urlsafe ?:1|0):Uint8Array
    deriveEcdhStreamKeys(pubBase64:string):Promise<{streamKey:Uint8Array, tmpPub:Uint8Array, macKey:Uint8Array}>
    assembleEcdhStreamHead(ssHeader:Uint8Array, tmpPub:Uint8Array, macKey:Uint8Array, isZip?:boolean):Promise<Uint8Array>
    openEcdhStreamHead(privateKeyB64:string, head:Uint8Array):Promise<{streamKey:Uint8Array, ssHeader:Uint8Array, isZip:boolean}>
  }


declare const __DEBUG__:boolean
/** 超过此字节数走 X. 流式。由构建注入：固定 8MB。 */
declare const __LARGE_FILE_THRESHOLD__:number

declare const __BUILD_TIME__:string
declare const __BUILD_MOD__:string

interface DataTransferItem {
  webkitGetAsEntry(): FileSystemEntry | null;
}

/** File System Access API（Chromium）；用于流式另存为 */
interface FileSystemWritableFileStream extends WritableStream<BufferSource | Blob | string> {
  write(data: BufferSource | Blob | string | { type: 'write'; data?: BufferSource | Blob | string; position?: number } | { type: 'seek'; position: number } | { type: 'truncate'; size: number }): Promise<void>;
  seek(position: number): Promise<void>;
  truncate(size: number): Promise<void>;
}

interface FileSystemFileHandle {
  createWritable(options?: { keepExistingData?: boolean }): Promise<FileSystemWritableFileStream>;
}


 
 
  