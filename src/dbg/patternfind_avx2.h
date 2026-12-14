#ifndef _PATTERNFIND_AVX2_H
#define _PATTERNFIND_AVX2_H

#include <stddef.h>
#include <vector>

// Needle layout shared between patternfind.cpp (prepared on the SSE2/scalar path)
// and patternfind_avx2.cpp (compiled with /arch:AVX2 in its own translation unit so the
// rest of the file keeps the default SSE2 baseline and needs no runtime guards).
struct PatternfindAvx2Needle
{
    unsigned char data;
    unsigned char mask;
    size_t offset;
};

struct PatternfindAvx2Params
{
    const unsigned char* data; // start of the buffer to scan
    size_t last; // datasize - patternSize: last valid match offset
    size_t datasize;
    const PatternfindAvx2Needle* needles;
    size_t needleCount;
    size_t anchor; // index of the primary anchor needle
    size_t secondAnchor; // index of the secondary anchor needle (dual kernel only)
    const unsigned char* verifyData; // 16 bytes of pattern data (verifyMask 0 = wildcard)
    const unsigned char* verifyMask; // 16 bytes of pattern masks
    bool vectorVerify; // true when patternSize <= 16 (single 16-byte masked compare)
    bool verifyTrivial; // needleCount == 2: passing both anchors already means a match
    std::vector<size_t>* outOffsets; // nullptr: first match only; else append every match
    size_t maxOut; // collect cap: stop once outOffsets->size() reaches this
};

// First match offset or (size_t)-1 when outOffsets == nullptr; otherwise the number of
// matches appended to *outOffsets. Caller must have checked patternfindHasAvx2().
size_t patternfindScanAvx2Dual(const PatternfindAvx2Params & params);
size_t patternfindScanAvx2Single(const PatternfindAvx2Params & params);

// Cached runtime check: OSXSAVE + AVX + AVX2 + YMM state enabled by the OS.
bool patternfindHasAvx2();

#endif // _PATTERNFIND_AVX2_H
