#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include "metal_bridge.h"

static id<MTLDevice> dev(void) {
    static id<MTLDevice> d;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ d = MTLCreateSystemDefaultDevice(); });
    return d;
}

static id<MTLCommandQueue> q(void) {
    static id<MTLCommandQueue> qq;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ qq = [dev() newCommandQueue]; });
    return qq;
}

// Forward declarations of MSL source builders
static NSString* eth_msl(void);
static NSString* noble_msl(void);

// ETH pipeline singleton
static id<MTLComputePipelineState> eth_pso(void) {
    static id<MTLComputePipelineState> pso;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSError* err = nil;
        id<MTLLibrary> lib = [dev() newLibraryWithSource:eth_msl() options:nil error:&err];
        if (err) {
            NSLog(@"Library compilation error for ETH: %@", err);
            return;
        }
        if (!lib) return;
        id<MTLFunction> fn = [lib newFunctionWithName:@"eth_match"];
        if (!fn) return;
        pso = [dev() newComputePipelineStateWithFunction:fn error:&err];
        if (err) {
            NSLog(@"PSO creation error for ETH: %@", err);
            return;
        }
    });
    return pso;
}

// Noble pipeline singleton
static id<MTLComputePipelineState> noble_pso(void) {
    static id<MTLComputePipelineState> pso;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSError* err = nil;
        id<MTLLibrary> lib = [dev() newLibraryWithSource:noble_msl() options:nil error:&err];
        if (err) {
            NSLog(@"Library compilation error for Noble: %@", err);
            return;
        }
        if (!lib) return;
        id<MTLFunction> fn = [lib newFunctionWithName:@"noble_match"];
        if (!fn) return;
        pso = [dev() newComputePipelineStateWithFunction:fn error:&err];
        if (err) {
            NSLog(@"PSO creation error for Noble: %@", err);
            return;
        }
    });
    return pso;
}

// ======== MSL source for Noble (sha256 -> ripemd160 -> bech32 data) ========
static NSString* noble_msl(void) {
    return
    @"#include <metal_stdlib>\n"
    @"#include <metal_atomic>\n"
    @"using namespace metal;\n"
    @"\n"
    @"// ---- SHA-256 ----\n"
    @"constant uint K[64] = {\n"
    @"  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,\n"
    @"  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,\n"
    @"  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,\n"
    @"  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,\n"
    @"  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,\n"
    @"  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,\n"
    @"  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,\n"
    @"  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };\n"
    @"\n"
    @"inline uint rotr(uint x, uint n){ n &= 31u; return (x>>n) | (x<<((32u-n)&31u)); }\n"
    @"inline uint Ch(uint x,uint y,uint z){ return (x&y)^(~x&z); }\n"
    @"inline uint Maj(uint x,uint y,uint z){ return (x&y)^(x&z)^(y&z); }\n"
    @"inline uint S0(uint x){ return rotr(x,2)^rotr(x,13)^rotr(x,22); }\n"
    @"inline uint S1(uint x){ return rotr(x,6)^rotr(x,11)^rotr(x,25); }\n"
    @"inline uint s0(uint x){ return rotr(x,7)^rotr(x,18)^(x>>3); }\n"
    @"inline uint s1(uint x){ return rotr(x,17)^rotr(x,19)^(x>>10); }\n"
    @"\n"
    @"struct Sha256 { uint a,b,c,d,e,f,g,h; };\n"
    @"\n"
    @"inline void sha256_one(const thread uchar* msg, uint len, thread uchar out[32]) {\n"
    @"    // message up to 64 bytes (we use 33 bytes compressed), single-block pad\n"
    @"    uint w[64];\n"
    @"    thread uchar m[64];\n"
    @"    // copy and pad\n"
    @"    for (uint i=0;i<64;i++) m[i]=0;\n"
    @"    for (uint i=0;i<len;i++) m[i]=msg[i];\n"
    @"    m[len]=0x80;\n"
    @"    uint64_t bitlen = (uint64_t)len * 8;\n"
    @"    // big-endian length at m[56..63]\n"
    @"    for (int i=0;i<8;i++) m[63-i] = (uchar)((bitlen>>(8*i))&0xff);\n"
    @"\n"
    @"    for (uint i=0;i<16;i++){\n"
    @"        w[i] = ((uint)m[i*4]<<24)|((uint)m[i*4+1]<<16)|((uint)m[i*4+2]<<8)|((uint)m[i*4+3]);\n"
    @"    }\n"
    @"    for (uint i=16;i<64;i++) w[i] = s1(w[i-2]) + w[i-7] + s0(w[i-15]) + w[i-16];\n"
    @"\n"
    @"    Sha256 H = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};\n"
    @"    uint a=H.a,b=H.b,c=H.c,d=H.d,e=H.e,f=H.f,g=H.g,h=H.h;\n"
    @"\n"
    @"    for (uint i=0;i<64;i++){\n"
    @"        uint t1=h + S1(e) + Ch(e,f,g) + K[i] + w[i];\n"
    @"        uint t2=S0(a)+Maj(a,b,c);\n"
    @"        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;\n"
    @"    }\n"
    @"    H.a+=a;H.b+=b;H.c+=c;H.d+=d;H.e+=e;H.f+=f;H.g+=g;H.h+=h;\n"
    @"\n"
    @"    uint Hs[8]={H.a,H.b,H.c,H.d,H.e,H.f,H.g,H.h};\n"
    @"    for (uint i=0;i<8;i++){\n"
    @"        out[i*4+0]=(uchar)((Hs[i]>>24)&0xff);\n"
    @"        out[i*4+1]=(uchar)((Hs[i]>>16)&0xff);\n"
    @"        out[i*4+2]=(uchar)((Hs[i]>>8)&0xff);\n"
    @"        out[i*4+3]=(uchar)(Hs[i]&0xff);\n"
    @"    }\n"
    @"}\n"
    @"\n"
    @"// ---- RIPEMD-160 (compact) ----\n"
    @"inline uint rol(uint x,uint n){ n &= 31u; return (x<<n) | (x>>((32u-n)&31u)); }\n"
    @"inline uint f1(uint x,uint y,uint z){ return x ^ y ^ z; }\n"
    @"inline uint f2(uint x,uint y,uint z){ return (x & y) | (~x & z); }\n"
    @"inline uint f3(uint x,uint y,uint z){ return (x | ~y) ^ z; }\n"
    @"inline uint f4(uint x,uint y,uint z){ return (x & z) | (y & ~z); }\n"
    @"inline uint f5(uint x,uint y,uint z){ return x ^ (y | ~z); }\n"
    @"\n"
    @"constant uint RL[80] = {\n"
    @"  11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,\n"
    @"  7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,\n"
    @"  11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,\n"
    @"  11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,\n"
    @"  9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6\n"
    @"};\n"
    @"constant uint RR[80] = {\n"
    @"  8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,\n"
    @"  9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,\n"
    @"  9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,\n"
    @"  15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,\n"
    @"  8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11\n"
    @"};\n"
    @"constant uint KL[5] = { 0x00000000,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e };\n"
    @"constant uint KR[5] = { 0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0x00000000 };\n"
    @"constant uint RLidx[80] = {\n"
    @"  0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,\n"
    @"  7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,\n"
    @"  3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,\n"
    @"  1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,\n"
    @"  4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13\n"
    @"};\n"
    @"constant uint RRidx[80] = {\n"
    @"  5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,\n"
    @"  6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,\n"
    @"  15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,\n"
    @"  8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,\n"
    @"  12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11\n"
    @"};\n"
    @"\n"
    @"inline void ripemd160_one(const thread uchar in[32], thread uchar out[20]) {\n"
    @"    // We hash exactly 32 bytes (SHA256 digest), 1-block pad to 64\n"
    @"    uint x[16];\n"
    @"    thread uchar m[64];\n"
    @"    for (uint i=0;i<64;i++) m[i]=0;\n"
    @"    for (uint i=0;i<32;i++) m[i]=in[i];\n"
    @"    m[32]=0x80;\n"
    @"    uint64_t bitlen = 32ull*8ull;\n"
    @"    for (int i=0;i<8;i++) m[56+i] = (uchar)((bitlen>>(8*i))&0xff);\n"
    @"\n"
    @"    for (uint i=0;i<16;i++){\n"
    @"        x[i] = ((uint)m[i*4+0]) | ((uint)m[i*4+1]<<8) | ((uint)m[i*4+2]<<16) | ((uint)m[i*4+3]<<24);\n"
    @"    }\n"
    @"\n"
    @"    uint al=0x67452301, bl=0xefcdab89, cl=0x98badcfe, dl=0x10325476, el=0xc3d2e1f0;\n"
    @"    uint ar=al, br=bl, cr=cl, dr=dl, er=el;\n"
    @"    for (uint i=0;i<80;i++){\n"
    @"        uint tl, tr;\n"
    @"        if      (i<16) { tl = rol(al + f1(bl,cl,dl) + x[RLidx[i]] + KL[0], RL[i]) + el;\n"
    @"                         tr = rol(ar + f5(br,cr,dr) + x[RRidx[i]] + KR[0], RR[i]) + er; }\n"
    @"        else if (i<32) { tl = rol(al + f2(bl,cl,dl) + x[RLidx[i]] + KL[1], RL[i]) + el;\n"
    @"                         tr = rol(ar + f4(br,cr,dr) + x[RRidx[i]] + KR[1], RR[i]) + er; }\n"
    @"        else if (i<48) { tl = rol(al + f3(bl,cl,dl) + x[RLidx[i]] + KL[2], RL[i]) + el;\n"
    @"                         tr = rol(ar + f3(br,cr,dr) + x[RRidx[i]] + KR[2], RR[i]) + er; }\n"
    @"        else if (i<64) { tl = rol(al + f4(bl,cl,dl) + x[RLidx[i]] + KL[3], RL[i]) + el;\n"
    @"                         tr = rol(ar + f2(br,cr,dr) + x[RRidx[i]] + KR[3], RR[i]) + er; }\n"
    @"        else           { tl = rol(al + f5(bl,cl,dl) + x[RLidx[i]] + KL[4], RL[i]) + el;\n"
    @"                         tr = rol(ar + f1(br,cr,dr) + x[RRidx[i]] + KR[4], RR[i]) + er; }\n"
    @"        al=el; el=dl; dl=rol(cl,10); cl=bl; bl=tl;\n"
    @"        ar=er; er=dr; dr=rol(cr,10); cr=br; br=tr;\n"
    @"    }\n"
    @"    // RIPEMD-160 finalization (combine left/right lines per spec)\n"
    @"    uint h0 = 0x67452301u, h1 = 0xefcdab89u, h2 = 0x98badcfeu, h3 = 0x10325476u, h4 = 0xc3d2e1f0u;\n"
    @"    uint t0 = h1 + cl + dr;\n"
    @"    h1 = h2 + dl + er;\n"
    @"    h2 = h3 + el + ar;\n"
    @"    h3 = h4 + al + br;\n"
    @"    h4 = h0 + bl + cr;\n"
    @"    h0 = t0;\n"
    @"\n"
    @"    uint Hout[5] = {h0,h1,h2,h3,h4};\n"
    @"    for (uint i=0;i<5;i++){\n"
    @"        out[i*4+0]=(uchar)( Hout[i]        &0xff);\n"
    @"        out[i*4+1]=(uchar)((Hout[i]>>8)   &0xff);\n"
    @"        out[i*4+2]=(uchar)((Hout[i]>>16)  &0xff);\n"
    @"        out[i*4+3]=(uchar)((Hout[i]>>24)  &0xff);\n"
    @"    }\n"
    @"}\n"
    @"\n"
    @"// bech32 charset\n"
    @"constant char B32[33] = \"qpzry9x8gf2tvdw0s3jn54khce6mua7l\";\n"
    @"\n"
    @"// convert 8-bit to 5-bit (pad=true)\n"
    @"inline uint convert_8_to_5(const thread uchar* in, uint inLen, thread uchar out5[40]) {\n"
    @"    uint acc=0, bits=0, idx=0;\n"
    @"    for (uint i=0;i<inLen;i++){\n"
    @"        acc = (acc<<8) | in[i];\n"
    @"        bits += 8;\n"
    @"        while (bits >= 5) {\n"
    @"            bits -= 5;\n"
    @"            out5[idx++] = (uchar)((acc>>bits)&31u);\n"
    @"        }\n"
    @"    }\n"
    @"    if (bits > 0) {\n"
    @"        out5[idx++] = (uchar)((acc<<(5-bits)) & 31u);\n"
    @"    }\n"
    @"    return idx; // number of 5-bit symbols\n"
    @"}\n"
    @"\n"
    @"// polymod over hrpExpand('noble') + data + 6 zeros\n"
    @"inline uint32_t bech32_polymod(const thread uchar* data, uint dataLen) {\n"
    @"    // hrpExpand('noble')\n"
    @"    const uchar hrp0[5] = {'n','o','b','l','e'};\n"
    @"    uint32_t chk = 1u;\n"
    @"    // expand hrp: part1 = each char >>5\n"
    @"    for (int i=0; i<5; ++i) {\n"
    @"        uchar v = (uchar)(hrp0[i]>>5);\n"
    @"        uint32_t b = (chk>>25);\n"
    @"        chk = ((chk & 0x1ffffff) << 5) ^ v;\n"
    @"        if (b & 1) chk ^= 0x3b6a57b2;\n"
    @"        if (b & 2) chk ^= 0x26508e6d;\n"
    @"        if (b & 4) chk ^= 0x1ea119fa;\n"
    @"        if (b & 8) chk ^= 0x3d4233dd;\n"
    @"        if (b & 16) chk ^= 0x2a1462b3;\n"
    @"    }\n"
    @"    // separator\n"
    @"    uint32_t b = (chk>>25);\n"
    @"    chk = ((chk & 0x1ffffff) << 5);\n"
    @"    if (b & 1) chk ^= 0x3b6a57b2;\n"
    @"    if (b & 2) chk ^= 0x26508e6d;\n"
    @"    if (b & 4) chk ^= 0x1ea119fa;\n"
    @"    if (b & 8) chk ^= 0x3d4233dd;\n"
    @"    if (b & 16) chk ^= 0x2a1462b3;\n"
    @"\n"
    @"    // part2: each char &31 of hrp\n"
    @"    for (int i=0; i<5; ++i) {\n"
    @"        uchar v = (uchar)(hrp0[i] & 31);\n"
    @"        uint32_t b2 = (chk>>25);\n"
    @"        chk = ((chk & 0x1ffffff) << 5) ^ v;\n"
    @"        if (b2 & 1) chk ^= 0x3b6a57b2;\n"
    @"        if (b2 & 2) chk ^= 0x26508e6d;\n"
    @"        if (b2 & 4) chk ^= 0x1ea119fa;\n"
    @"        if (b2 & 8) chk ^= 0x3d4233dd;\n"
    @"        if (b2 & 16) chk ^= 0x2a1462b3;\n"
    @"    }\n"
    @"\n"
    @"    // data\n"
    @"    for (uint i=0;i<dataLen;i++){\n"
    @"        uint32_t bb = (chk>>25);\n"
    @"        chk = ((chk & 0x1ffffff) << 5) ^ (uint32_t)data[i];\n"
    @"        if (bb & 1) chk ^= 0x3b6a57b2;\n"
    @"        if (bb & 2) chk ^= 0x26508e6d;\n"
    @"        if (bb & 4) chk ^= 0x1ea119fa;\n"
    @"        if (bb & 8) chk ^= 0x3d4233dd;\n"
    @"        if (bb & 16) chk ^= 0x2a1462b3;\n"
    @"    }\n"
    @"    // append 6 zero 5-bit values per Bech32 to prepare checksum\n"
    @"    for (int i=0;i<6;i++) {\n"
    @"        uint32_t bb2 = (chk>>25);\n"
    @"        chk = ((chk & 0x1ffffff) << 5);\n"
    @"        if (bb2 & 1) chk ^= 0x3b6a57b2;\n"
    @"        if (bb2 & 2) chk ^= 0x26508e6d;\n"
    @"        if (bb2 & 4) chk ^= 0x1ea119fa;\n"
    @"        if (bb2 & 8) chk ^= 0x3d4233dd;\n"
    @"        if (bb2 & 16) chk ^= 0x2a1462b3;\n"
    @"    }\n"
    @"    return chk;\n"
    @"}\n"
    @"\n"
    @"kernel void noble_match(\n"
    @"    device const uchar* pubsXY  [[buffer(0)]], // n * 64 (X||Y)\n"
    @"    device const char*  pfx     [[buffer(1)]],\n"
    @"    constant int&       pfxn    [[buffer(2)]],\n"
    @"    device const char*  sfx     [[buffer(3)]],\n"
    @"    constant int&       sfxn    [[buffer(4)]],\n"
    @"    constant int&       checksumSpan [[buffer(5)]],\n"
    @"    device atomic_int*  foundIx [[buffer(6)]],\n"
    @"    device uchar*       outAddr [[buffer(7)]],\n"
    @"    constant int&       n       [[buffer(8)]],\n"
    @"    uint gid [[thread_position_in_grid]]\n"
    @") {\n"
    @"    if ((int)gid >= n) return;\n"
    @"\n"
    @"    // 1) load X, Y, build compressed pubkey (33 bytes)\n"
    @"    const device uchar* XY = pubsXY + gid*64;\n"
    @"    uchar comp[33];\n"
    @"    // prefix: 0x02 if Y even, else 0x03 (check last byte LSB)\n"
    @"    comp[0] = ( (XY[63] & 1u) == 0u ) ? (uchar)0x02 : (uchar)0x03;\n"
    @"    // X big-endian copied as-is\n"
    @"    for (int i=0;i<32;i++) comp[1+i] = XY[i];\n"
    @"\n"
    @"    // 2) sha256 -> ripemd160\n"
    @"    uchar h256[32];\n"
    @"    sha256_one(&comp[0], 33u, h256);\n"
    @"    uchar h160[20];\n"
    @"    ripemd160_one(h256, h160);\n"
    @"    // 3) bech32 data-part (8->5)\n"
    @"    uchar data5[40];\n"
    @"    uint dlen = convert_8_to_5(h160, 20u, data5);\n"
    @"\n"
    @"    // make ASCII data-part\n"
    @"    char dstr[64];\n"
    @"    for (uint i=0;i<dlen;i++) dstr[i] = B32[data5[i]];\n"
    @"    int dstrlen = (int)dlen;\n"
    @"\n"
    @"    // 4) optional checksum (up to 6 chars) for suffix extension\n"
    @"    char cstr[6];\n"
    @"    int clen = 0;\n"
    @"    if (checksumSpan > 0) {\n"
    @"        uint32_t pm = bech32_polymod(data5, dlen);\n"
    @"        uint32_t chk = pm ^ 1u;\n"
    @"        for (int i=0;i<6;i++){\n"
    @"            uchar v = (uchar)((chk >> (5*(5-i))) & 31u);\n"
    @"            cstr[i] = B32[v];\n"
    @"        }\n"
    @"        clen = (checksumSpan <= 6) ? checksumSpan : 6;\n"
    @"    }\n"
    @"\n"
    @"    // 5) prefix match on data-part\n"
    @"    bool ok = true;\n"
    @"    if (pfxn > 0) {\n"
    @"        if (pfxn > dstrlen) ok = false;\n"
    @"        else {\n"
    @"            for (int i=0;i<pfxn;i++) {\n"
    @"                if (dstr[i] != pfx[i]) { ok=false; break; }\n"
    @"            }\n"
    @"        }\n"
    @"    }\n"
    @"\n"
    @"    // 6) suffix match on data-part, possibly extended by some checksum chars\n"
    @"    if (ok && sfxn > 0) {\n"
    @"        int totLen = dstrlen + clen;\n"
    @"        if (sfxn > totLen) ok = false;\n"
    @"        else {\n"
    @"            // compare sfx against tail of (data + checksum[0:clen])\n"
    @"            int start = totLen - sfxn;\n"
    @"            for (int i=0;i<sfxn;i++) {\n"
    @"                char ch;\n"
    @"                int pos = start + i;\n"
    @"                if (pos < dstrlen) ch = dstr[pos];\n"
    @"                else ch = cstr[pos - dstrlen];\n"
    @"                if (ch != sfx[i]) { ok=false; break; }\n"
    @"            }\n"
    @"        }\n"
    @"    }\n"
    @"    if (!ok) return;\n"
    @"    // 7) publish first-wins (use explicit expected variable per MSL rules)\n"
    @"    int expected = -1;\n"
    @"    if (atomic_compare_exchange_weak_explicit(foundIx, &expected, (int)gid, memory_order_relaxed, memory_order_relaxed)) {\n"
    @"        for (int i=0;i<20;i++) outAddr[i] = h160[i];\n"
    @"    }\n"
    @"}\n";
}

// Shared launcher: compiles the MSL and runs the kernel
static int launch_noble_kernel(const void* pubs, int n,
                               const char* pfx, int pfxn,
                               const char* sfx, int sfxn,
                               int checksumSpan,
                               unsigned char out_addr[20]) {
    id<MTLComputePipelineState> pso = noble_pso();
    if (!pso) return -1;

    id<MTLCommandBuffer> cb = [q() commandBuffer];
    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
    [ce setComputePipelineState:pso];

    id<MTLDevice> D = dev();
    id<MTLBuffer> bPubs = [D newBufferWithBytes:pubs length:(NSUInteger)n*64 options:MTLResourceStorageModeShared];
    id<MTLBuffer> bPfx  = pfxn ? [D newBufferWithBytes:pfx length:(NSUInteger)pfxn options:MTLResourceStorageModeShared] : nil;
    id<MTLBuffer> bSfx  = sfxn ? [D newBufferWithBytes:sfx length:(NSUInteger)sfxn options:MTLResourceStorageModeShared] : nil;

    int initIdx = -1;
    id<MTLBuffer> bFound= [D newBufferWithBytes:&initIdx length:sizeof(int) options:MTLResourceStorageModeShared];
    unsigned char zero20[20] = {0};
    id<MTLBuffer> bOut  = [D newBufferWithBytes:zero20 length:20 options:MTLResourceStorageModeShared];

    [ce setBuffer:bPubs offset:0 atIndex:0];
    if (bPfx) [ce setBuffer:bPfx  offset:0 atIndex:1];
    int ipfxn = pfxn;
    [ce setBytes:&ipfxn length:sizeof(int) atIndex:2];
    if (bSfx) [ce setBuffer:bSfx  offset:0 atIndex:3];
    int isfxn = sfxn;
    [ce setBytes:&isfxn length:sizeof(int) atIndex:4];
    int ics = checksumSpan;
    if (ics < 0) ics = 0; else if (ics > 6) ics = 6;
    [ce setBytes:&ics length:sizeof(int) atIndex:5];
    [ce setBuffer:bFound offset:0 atIndex:6];
    [ce setBuffer:bOut   offset:0 atIndex:7];
    int inN = n;
    [ce setBytes:&inN length:sizeof(int) atIndex:8];

    // Dispatch using device-tuned threadgroup size
    NSUInteger w = pso.threadExecutionWidth;
    NSUInteger mt = pso.maxTotalThreadsPerThreadgroup;
    NSUInteger tg = MIN(mt, w * 4);
    if (tg == 0) tg = 64; // safety
    MTLSize threadsPerTG = MTLSizeMake(tg,1,1);
    MTLSize threads = MTLSizeMake((NSUInteger)n,1,1);
    [ce dispatchThreads:threads threadsPerThreadgroup:threadsPerTG];

    [ce endEncoding];
    [cb commit];
    [cb waitUntilCompleted];

    // read result
    int* foundIx = (int*)[bFound contents];
    if (*foundIx >= 0) {
        memcpy(out_addr, [bOut contents], 20);
        return *foundIx;
    }
    return -1;
}

// ---- C ABI ----
int metal_noble_match(const void* pubs, int n,
                      const char* pfx, int pfxn,
                      const char* sfx, int sfxn,
                      int checksumSpan,
                      unsigned char out_addr[20]) {
    return launch_noble_kernel(pubs, n, pfx, pfxn, sfx, sfxn, checksumSpan, out_addr);
}

// ---- ETH helpers (host) ----
static NSString* eth_msl(void) {
    return
    @"#include <metal_stdlib>\n"
    @"#include <metal_atomic>\n"
    @"using namespace metal;\n"
    @"\n"
    @"constant ulong RC[24] = {\n"
    @"  0x0000000000000001UL,0x0000000000008082UL,0x800000000000808aUL,0x8000000080008000UL,\n"
    @"  0x000000000000808bUL,0x0000000080000001UL,0x8000000080008081UL,0x8000000000008009UL,\n"
    @"  0x000000000000008aUL,0x0000000000000088UL,0x0000000080008009UL,0x000000008000000aUL,\n"
    @"  0x000000008000808bUL,0x800000000000008bUL,0x8000000000008089UL,0x8000000000008003UL,\n"
    @"  0x8000000000008002UL,0x8000000000000080UL,0x000000000000800aUL,0x800000008000000aUL,\n"
    @"  0x8000000080008081UL,0x8000000000008080UL,0x0000000080000001UL,0x8000000080008008UL };\n"
    @"\n"
    @"inline ulong rotl64(ulong x, uint n){ n&=63u; return (x<<n) | (x>>((64u-n)&63u)); }\n"
    @"\n"
    @"inline void keccak_f1600(thread ulong A[25]) {\n"
    @"  // Correct rotation amounts for Keccak-f[1600]\n"
    @"  const uint r[25] = { 0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14 };\n"
    @"  \n"
    @"  for (int ir=0; ir<24; ++ir) {\n"
    @"    // Theta\n"
    @"    ulong C[5];\n"
    @"    for (int x=0;x<5;++x) C[x]=A[x]^A[x+5]^A[x+10]^A[x+15]^A[x+20];\n"
    @"    ulong D0 = rotl64(C[1],1) ^ C[4];\n"
    @"    ulong D1 = rotl64(C[2],1) ^ C[0];\n"
    @"    ulong D2 = rotl64(C[3],1) ^ C[1];\n"
    @"    ulong D3 = rotl64(C[4],1) ^ C[2];\n"
    @"    ulong D4 = rotl64(C[0],1) ^ C[3];\n"
    @"    for (int y=0;y<25;y+=5){ A[y]^=D0; A[y+1]^=D1; A[y+2]^=D2; A[y+3]^=D3; A[y+4]^=D4; }\n"
    @"    \n"
    @"    // Rho and Pi\n"
    @"    ulong B[25];\n"
    @"    // B[0] = A[0] (no rotation)\n"
    @"    B[0] = A[0];\n"
    @"    \n"
    @"    // Apply pi permutation and rho rotations\n"
    @"    // The pi permutation: (x,y) -> (y, 2x+3y mod 5)\n"
    @"    ulong t = A[1];  // Start with A[0,1]\n"
    @"    uint x = 1, y = 0;\n"
    @"    for (int j=0; j<24; ++j) {\n"
    @"      uint b_idx = y*5 + x;\n"
    @"      uint next_x = y;\n"
    @"      uint next_y = (2*x + 3*y) % 5;\n"
    @"      B[next_y*5 + next_x] = rotl64(t, r[b_idx]);\n"
    @"      x = next_x;\n"
    @"      y = next_y;\n"
    @"      t = A[y*5 + x];\n"
    @"    }\n"
    @"    \n"
    @"    // Chi\n"
    @"    for (int y=0;y<25;y+=5){ \n"
    @"      ulong b0=B[y],b1=B[y+1],b2=B[y+2],b3=B[y+3],b4=B[y+4];\n"
    @"      A[y]   = b0 ^ ((~b1)&b2);\n"
    @"      A[y+1] = b1 ^ ((~b2)&b3);\n"
    @"      A[y+2] = b2 ^ ((~b3)&b4);\n"
    @"      A[y+3] = b3 ^ ((~b4)&b0);\n"
    @"      A[y+4] = b4 ^ ((~b0)&b1);\n"
    @"    }\n"
    @"    \n"
    @"    // Iota\n"
    @"    A[0] ^= RC[ir];\n"
    @"  }\n"
    @"}\n"
    @"\n"
    @"inline ulong load_le64(const device uchar* p){\n"
    @"  return (ulong)p[0] | ((ulong)p[1]<<8) | ((ulong)p[2]<<16) | ((ulong)p[3]<<24)\n"
    @"       | ((ulong)p[4]<<32) | ((ulong)p[5]<<40) | ((ulong)p[6]<<48) | ((ulong)p[7]<<56);\n"
    @"}\n"
    @"inline void store_le64(thread uchar* d, ulong v){\n"
    @"  d[0]=(uchar)v; d[1]=(uchar)(v>>8); d[2]=(uchar)(v>>16); d[3]=(uchar)(v>>24);\n"
    @"  d[4]=(uchar)(v>>32); d[5]=(uchar)(v>>40); d[6]=(uchar)(v>>48); d[7]=(uchar)(v>>56);\n"
    @"}\n"
    @"\n"
    @"inline uchar nib20(const thread uchar a20[20], int n){ \n"
    @"  int bi=n>>1; \n"
    @"  uchar b=a20[bi];\n"
    @"  return (n&1) ? (uchar)(b & 0x0f) : (uchar)((b>>4) & 0x0f); \n"
    @"}\n"
    @"\n"
    @"kernel void eth_match(\n"
    @"  device const uchar* pubsXY  [[buffer(0)]],\n"
    @"  device atomic_int*  foundIx [[buffer(1)]],\n"
    @"  device uchar*       outAddr [[buffer(2)]],\n"
    @"  device const uchar* pfxN    [[buffer(3)]],\n"
    @"  device const uchar* sfxN    [[buffer(4)]],\n"
    @"  constant int&       pfxn    [[buffer(5)]],\n"
    @"  constant int&       sfxn    [[buffer(6)]],\n"
    @"  constant int&       n       [[buffer(7)]],\n"
    @"  uint gid [[thread_position_in_grid]]){\n"
    @"  if ((int)gid >= n) return;\n"
    @"  \n"
    @"  thread ulong A[25]; \n"
    @"  for (int i=0;i<25;++i) A[i]=0UL;\n"
    @"  \n"
    @"  const device uchar* XY = pubsXY + gid*64;\n"
    @"  \n"
    @"  // absorb 64 bytes as little-endian lanes 0..7\n"
    @"  for (int i=0;i<8;++i) A[i] = load_le64(&XY[i*8]);\n"
    @"  \n"
    @"  // Keccak-256 padding (len=64): 0x01 at byte 64, 0x80 at byte 135\n"
    @"  A[8]  ^= 0x0000000000000001UL;  // domain at offset 64 (lane 8, byte 0)\n"
    @"  A[16] ^= 0x8000000000000000UL;  // final bit at offset 135 (lane 16, byte 7)\n"
    @"  \n"
    @"  keccak_f1600(A);\n"
    @"  \n"
    @"  // squeeze 32 bytes from lanes 0..3\n"
    @"  uchar dig[32]; \n"
    @"  for (int i=0;i<4;++i) store_le64(&dig[i*8], A[i]);\n"
    @"  \n"
    @"  // Ethereum address is last 20 bytes of digest\n"
    @"  uchar addr[20]; \n"
    @"  for (int i=0;i<20;++i) addr[i] = dig[12+i];\n"
    @"  \n"
    @"  // Check prefix match\n"
    @"  if (pfxn>0){ \n"
    @"    for (int j=0;j<pfxn;j++){ \n"
    @"      if (pfxN[j] != nib20(addr,j)) return; \n"
    @"    } \n"
    @"  }\n"
    @"  \n"
    @"  // Check suffix match\n"
    @"  if (sfxn>0){ \n"
    @"    for (int j=0;j<sfxn;j++){ \n"
    @"      int k=40-sfxn+j; \n"
    @"      if (sfxN[j] != nib20(addr,k)) return; \n"
    @"    } \n"
    @"  }\n"
    @"  \n"
    @"  // First match wins\n"
    @"  int expected=-1;\n"
    @"  if (atomic_compare_exchange_weak_explicit(foundIx,&expected,(int)gid,memory_order_relaxed,memory_order_relaxed)){\n"
    @"    for (int i=0;i<20;i++) outAddr[i]=addr[i];\n"
    @"  }\n"
    @"}\n";
}

static BOOL hexToNibbles(const char* s, int n, uint8_t* out) {
    for (int i=0;i<n;i++){
        char c = s[i];
        uint8_t v;
        if (c>='0' && c<='9') v = (uint8_t)(c - '0');
        else if (c>='a' && c<='f') v = (uint8_t)(10 + c - 'a');
        else if (c>='A' && c<='F') v = (uint8_t)(10 + c - 'A');
        else return NO;
        out[i] = (uint8_t)(v & 0x0F);
    }
    return YES;
}

// Shared launcher for ETH (keccak-256)
static int launch_eth_kernel(const void* pubs, int n,
                             const char* pfx, int pfxn,
                             const char* sfx, int sfxn,
                             unsigned char out_addr[20]) {
    id<MTLComputePipelineState> pso = eth_pso();
    if (!pso) return -1;

    id<MTLCommandBuffer> cb = [q() commandBuffer];
    id<MTLComputeCommandEncoder> ce = [cb computeCommandEncoder];
    [ce setComputePipelineState:pso];

    id<MTLDevice> D = dev();
    id<MTLBuffer> bPubs = [D newBufferWithBytes:pubs length:(NSUInteger)n*64 options:MTLResourceStorageModeShared];
    uint8_t* pfxN = NULL; uint8_t* sfxN = NULL;
    if (pfxn > 0) {
        pfxN = (uint8_t*)malloc((size_t)pfxn);
        if (!hexToNibbles(pfx, pfxn, pfxN)) { if (pfxN) free(pfxN); return -2; }
    }
    if (sfxn > 0) {
        sfxN = (uint8_t*)malloc((size_t)sfxn);
        if (!hexToNibbles(sfx, sfxn, sfxN)) { if (pfxN) free(pfxN); if (sfxN) free(sfxN); return -3; }
    }

    id<MTLBuffer> bPfx = (pfxn>0) ? [D newBufferWithBytes:pfxN length:(NSUInteger)pfxn options:MTLResourceStorageModeShared] : nil;
    id<MTLBuffer> bSfx = (sfxn>0) ? [D newBufferWithBytes:sfxN length:(NSUInteger)sfxn options:MTLResourceStorageModeShared] : nil;

    int neg1 = -1;
    id<MTLBuffer> bFound = [D newBufferWithBytes:&neg1 length:sizeof(int)
                                         options:MTLResourceStorageModeShared];
    uint8_t zero20[20] = {0};
    id<MTLBuffer> bAddr  = [D newBufferWithBytes:zero20 length:20
                                         options:MTLResourceStorageModeShared];

    [ce setBuffer:bPubs  offset:0 atIndex:0];
    [ce setBuffer:bFound offset:0 atIndex:1];              // pointer arg
    [ce setBuffer:bAddr  offset:0 atIndex:2];              // pointer arg
    if (bPfx) [ce setBuffer:bPfx  offset:0 atIndex:3];     // optional
    if (bSfx) [ce setBuffer:bSfx  offset:0 atIndex:4];     // optional
    [ce setBytes:&pfxn   length:sizeof(int) atIndex:5];    // scalars
    [ce setBytes:&sfxn   length:sizeof(int) atIndex:6];
    [ce setBytes:&n      length:sizeof(int) atIndex:7];

    MTLSize grid = MTLSizeMake((NSUInteger)n, 1, 1);
    NSUInteger w  = pso.threadExecutionWidth;
    NSUInteger tg = MIN(pso.maxTotalThreadsPerThreadgroup, w*4);
    MTLSize tgsz  = MTLSizeMake(tg, 1, 1);
    [ce dispatchThreads:grid threadsPerThreadgroup:tgsz];

    [ce endEncoding];
    [cb commit];
    [cb waitUntilCompleted];

    // free temporary pattern memory
    if (pfxN) free(pfxN);
    if (sfxN) free(sfxN);
    int* foundIx = (int*)[bFound contents];
    if (*foundIx >= 0) {
        memcpy(out_addr, [bAddr contents], 20);
        return *foundIx;
    }
    return -1;
}

int metal_keccak_match(const void* pubs, int n,
                       const char* pfx, int pfxn,
                       const char* sfx, int sfxn,
                       unsigned char out_addr[20]) {
    return launch_eth_kernel(pubs, n, pfx, pfxn, sfx, sfxn, out_addr);
}