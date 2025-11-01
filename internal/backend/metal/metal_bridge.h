#ifndef VANIGO_METAL_BRIDGE_H
#define VANIGO_METAL_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

// pubs: n * 64 bytes of X||Y (uncompressed, without 0x04)
// pfx/sfx: ASCII hex (0-9a-fA-F); any length
// out_addr: 20-byte ETH address if a match is found
// returns: index of first match, or -1 if none
int metal_keccak_match(const void* pubs, int n,
                       const char* pfx, int pfxn,
                       const char* sfx, int sfxn,
                       unsigned char out_addr[20]);

int metal_noble_match(const void* pubs, int n,
                      const char* pfx, int pfxn,
                      const char* sfx, int sfxn,
                      int checksumSpan,
                      unsigned char out_addr[20]);

#ifdef __cplusplus
}
#endif

#endif // VANIGO_METAL_BRIDGE_H