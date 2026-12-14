#include "patternfind.h"
#include "patternfind_avx2.h"
#include <vector>
#include <algorithm>
#include <memory>
#include <cstring>
#include <cstdlib>
#include <atomic>
#include <mutex>
#include <thread>

// The x64 build always has SSE2 and the x86 build has it as long as the compiler is allowed to
// emit it (/arch:SSE2, which is the MSVC default). Everything below has a scalar fallback, so the
// file still compiles and runs for any other target.
#if defined(_M_X64) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#define PATTERNFIND_SSE2
#include <emmintrin.h>
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
// The AVX2 kernels live in patternfind_avx2.cpp, its own translation unit so it can be built
// with /arch:AVX2 without raising the baseline of this file. Only MSVC x86/x64 builds dispatch
// to them (guarded by a cached CPUID check); other targets keep the SSE2/scalar kernels.
#define PATTERNFIND_AVX2_DISPATCH
#endif

using namespace std;

static inline bool isHex(char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F') || (ch >= 'a' && ch <= 'f');
}

static inline string formathexpattern(const string & patterntext)
{
    string result;
    int len = (int)patterntext.length();
    for(int i = 0; i < len; i++)
        if(patterntext[i] == '?' || isHex(patterntext[i]))
            result += patterntext[i];
    return result;
}

static inline int hexchtoint(char ch)
{
    if(ch >= '0' && ch <= '9')
        return ch - '0';
    else if(ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    else if(ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    return -1;
}

bool patterntransform(const string & patterntext, vector<PatternByte> & pattern)
{
    pattern.clear();

    //reject patterns with unsupported charcters
    for(char ch : patterntext)
        if(ch != '?' && ch != ' ' && !isHex(ch))
            return false;

    string formattext = formathexpattern(patterntext);
    int len = (int)formattext.length();
    if(!len)
        return false;

    if(len % 2) //not a multiple of 2
    {
        formattext += '?';
        len++;
    }

    PatternByte newByte = {};
    for(int i = 0, j = 0; i < len; i++)
    {
        int shift = j ? 0 : 4;

        if(formattext[i] != '?')
        {
            newByte.data |= (hexchtoint(formattext[i]) & 0xF) << shift;
            newByte.mask |= 0xf << shift;
        }

        j++;
        if(j == 2) //two nibbles = one byte
        {
            j = 0;
            pattern.push_back(newByte);
            newByte = {};
        }
    }

    //reject wildcard only patterns
    bool allWildcard = std::all_of(pattern.begin(), pattern.end(), [](const PatternByte & patternByte)
    {
        return patternByte.mask == 0x00;
    });
    if(allWildcard)
        return false;

    return true;
}

size_t patternfind(const unsigned char* data, size_t datasize, const char* pattern, int* patternsize)
{
    string patterntext(pattern);
    vector<PatternByte> searchpattern;
    if(!patterntransform(patterntext, searchpattern))
        return -1;
    return patternfind(data, datasize, searchpattern);
}

static inline void patternwritebyte(unsigned char* byte, const PatternByte & pbyte)
{
    *byte = pbyte.data | (*byte & ~pbyte.mask);
}

void patternwrite(unsigned char* data, size_t datasize, const char* pattern)
{
    vector<PatternByte> writepattern;
    string patterntext(pattern);
    if(!patterntransform(patterntext, writepattern))
        return;
    size_t writepatternsize = writepattern.size();
    if(writepatternsize > datasize)
        writepatternsize = datasize;
    for(size_t i = 0; i < writepatternsize; i++)
        patternwritebyte(&data[i], writepattern.at(i));
}

bool patternsnr(unsigned char* data, size_t datasize, const char* searchpattern, const char* replacepattern)
{
    size_t found = patternfind(data, datasize, searchpattern);
    if(found == -1)
        return false;
    patternwrite(data + found, datasize - found, replacepattern);
    return true;
}

namespace
{

// One constrained byte of the pattern. mask == 0xFF is a fully literal byte, mask == 0x00 is a
// wildcard (ignored) and everything else is a partially masked (nibble) byte. The layout is
// shared with the AVX2 translation unit (patternfind_avx2.h).
typedef PatternfindAvx2Needle PatternNeedle;

// Patterns with up to this many constrained bytes do not allocate at all.
const size_t PATTERNFIND_STACK_NEEDLES = 64;

// Number of pattern bytes that the vectorized verifier can check at once.
const size_t PATTERNFIND_VERIFY_BYTES = 16;

// The scanning kernels must stay call- and branch-free: a call in the middle of the scan loop is
// both a pipeline stall and, on MSVC, a reason to insert a vzeroupper and to spill the broadcast
// constants to the stack. Force inlining keeps the loop tight.
#if defined(_MSC_VER)
#define PATTERNFIND_INLINE __forceinline
#define PATTERNFIND_NOINLINE __declspec(noinline)
#else
#define PATTERNFIND_INLINE inline __attribute__((always_inline))
#define PATTERNFIND_NOINLINE __attribute__((noinline))
#endif

static PATTERNFIND_INLINE unsigned patterfindPopCount(unsigned char value)
{
    // Branchless popcount: called per pattern byte while preparing, so it must be cheap.
    unsigned count = value;
    count = count - ((count >> 1) & 0x55);
    count = (count & 0x33) + ((count >> 2) & 0x33);
    return (count + (count >> 4)) & 0x0F;
}

static PATTERNFIND_INLINE unsigned patterfindCtz(unsigned value)
{
    // value is never zero here
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned long index;
    _BitScanForward(&index, value);
    return (unsigned)index;
#elif defined(__GNUC__)
    return (unsigned)__builtin_ctz(value);
#else
    unsigned count = 0;
    while(!(value & 1))
    {
        value >>= 1;
        count++;
    }
    return count;
#endif
}

// Everything patternfind needs to know about the pattern, computed once per call.
// The needles are ordered by descending offset: fully literal bytes first, partially masked bytes
// afterwards. That is the order of the original implementation, which relies on the observation
// that the least common bytes tend to be at the end of the pattern - so needles[0] is the best
// byte to scan for.
class PreparedPattern
{
public:
    explicit PreparedPattern(const vector<PatternByte> & pattern)
        : size(pattern.size()), needleCount(0), literalCount(0), anchor(0), secondAnchor(0),
          hasSecondAnchor(false), matchable(true), needles(stackNeedles)
    {
        memset(verifyData, 0, sizeof(verifyData));
        memset(verifyMask, 0, sizeof(verifyMask));

        for(size_t i = 0; i < size; i++)
        {
            const PatternByte & patternByte = pattern[i];
            if(i < PATTERNFIND_VERIFY_BYTES)
            {
                // A wildcard byte must be a no-op in the vectorized verifier: mask 0 and value 0.
                verifyData[i] = patternByte.mask == 0x00 ? 0x00 : patternByte.data;
                verifyMask[i] = patternByte.mask;
            }
            if(patternByte.mask == 0xFF)
            {
                needleCount++;
                literalCount++;
            }
            else if(patternByte.mask != 0x00)
            {
                needleCount++;
                // A partially masked byte whose data has bits outside of the mask can never match:
                // the original implementation tests (byte & mask) == data, which is never true then.
                if((patternByte.data & (unsigned char)~patternByte.mask) != 0)
                    matchable = false;
            }
        }

        if(needleCount > PATTERNFIND_STACK_NEEDLES)
        {
            heapNeedles.reset(new PatternNeedle[needleCount]);
            needles = heapNeedles.get();
        }

        // Second pass: literals are written from the front, partially masked bytes right behind
        // them, both in descending offset order - all in one backward sweep.
        size_t literalIndex = 0;
        size_t partialIndex = literalCount;
        for(size_t i = size; i--;)
        {
            const PatternByte & patternByte = pattern[i];
            if(patternByte.mask == 0xFF)
                needles[literalIndex++] = { patternByte.data, patternByte.mask, i };
            else if(patternByte.mask != 0x00)
                needles[partialIndex++] = { patternByte.data, patternByte.mask, i };
        }

        if(needleCount == 0)
            return;

        // The byte that is scanned for. A fully literal byte is always the best choice; if there is
        // none, take the most specific nibble byte.
        if(literalCount == 0)
        {
            unsigned best = 0;
            for(size_t i = 0; i < needleCount; i++)
            {
                unsigned bits = patterfindPopCount(needles[i].mask);
                if(bits > best)
                {
                    best = bits;
                    anchor = i;
                }
            }
        }

        // A second byte that is compared in the same pass. Two independent bytes reduce the number of
        // candidate positions by a factor of 256, which is worth much more than the extra compare
        // (verifying a candidate costs far more than scanning over it). Literal bytes are the most
        // selective ones, so two literals are picked without any extra work: the highest offset one
        // (the anchor) and the lowest offset one, which is the most independent choice.
        if(needleCount > 1)
        {
            if(literalCount > 1)
            {
                secondAnchor = literalCount - 1;
            }
            else
            {
                unsigned best = 0;
                for(size_t i = 0; i < needleCount; i++)
                {
                    if(i == anchor)
                        continue;
                    unsigned bits = patterfindPopCount(needles[i].mask);
                    if(bits > best)
                    {
                        best = bits;
                        secondAnchor = i;
                    }
                }
            }
            hasSecondAnchor = true;
        }
    }

    size_t patternSize() const
    {
        return size;
    }

    bool canMatch() const
    {
        return matchable && needleCount != 0;
    }

    const PatternNeedle* getNeedles() const
    {
        return needles;
    }

    size_t getNeedleCount() const
    {
        return needleCount;
    }

    size_t getAnchor() const
    {
        return anchor;
    }

    size_t getSecondAnchor() const
    {
        return secondAnchor;
    }

    bool hasSecond() const
    {
        return hasSecondAnchor;
    }

    const unsigned char* getVerifyData() const
    {
        return verifyData;
    }

    const unsigned char* getVerifyMask() const
    {
        return verifyMask;
    }

private:
    size_t size;
    size_t needleCount;
    size_t literalCount;
    size_t anchor;
    size_t secondAnchor;
    bool hasSecondAnchor;
    bool matchable;
    unsigned char verifyData[PATTERNFIND_VERIFY_BYTES];
    unsigned char verifyMask[PATTERNFIND_VERIFY_BYTES];
    PatternNeedle stackNeedles[PATTERNFIND_STACK_NEEDLES];
    unique_ptr<PatternNeedle[]> heapNeedles;
    PatternNeedle* needles;
};

static PATTERNFIND_INLINE bool patterfindVerifyScalar(const PreparedPattern & prepared, const unsigned char* candidate)
{
    const PatternNeedle* needles = prepared.getNeedles();
    const size_t needleCount = prepared.getNeedleCount();
    for(size_t i = 0; i < needleCount; i++)
        if((candidate[needles[i].offset] & needles[i].mask) != needles[i].data)
            return false;
    return true;
}

static PATTERNFIND_INLINE size_t patterfindScanScalar(const PreparedPattern & prepared, const unsigned char* data, size_t start, size_t last)
{
    const PatternNeedle & anchor = prepared.getNeedles()[prepared.getAnchor()];
    for(size_t i = start; i <= last; i++)
    {
        if((data[i + anchor.offset] & anchor.mask) == anchor.data && patterfindVerifyScalar(prepared, data + i))
            return i;
    }
    return -1;
}

#if defined(PATTERNFIND_SSE2)

// Checks the whole pattern (up to 16 bytes) with one compare. The caller guarantees that at least
// 16 bytes are readable at the candidate.
static PATTERNFIND_INLINE bool patterfindVerifySse2(const PreparedPattern & prepared, const unsigned char* candidate)
{
    const __m128i value = _mm_loadu_si128((const __m128i*)prepared.getVerifyData());
    const __m128i mask = _mm_loadu_si128((const __m128i*)prepared.getVerifyMask());
    const __m128i bytes = _mm_loadu_si128((const __m128i*)candidate);
    const __m128i equal = _mm_cmpeq_epi8(_mm_and_si128(bytes, mask), value);
    return (unsigned)_mm_movemask_epi8(equal) == 0xFFFFu;
}

// Scans for two anchor bytes at the same time and ANDs their hit masks. Only positions where both
// anchors match are verified, which is 256 times fewer candidates than a single anchor.
// VectorVerify selects the 16 byte pattern compare for the candidate verification; it requires
// patternSize() <= 16 and the caller has to keep the candidate 16 bytes away from the end.
// Collect appends every verified match to *outOffsets (stopping at maxOut) and returns the count
// appended; otherwise the first verified match (or -1) is returned.
template<bool MaskedAnchor, bool MaskedSecond, bool VectorVerify, bool Collect>
static size_t patterfindScanSse2Dual(const PreparedPattern & prepared, const unsigned char* data, size_t last, size_t datasize, std::vector<size_t>* outOffsets, size_t maxOut)
{
    const PatternNeedle & anchor = prepared.getNeedles()[prepared.getAnchor()];
    const PatternNeedle & second = prepared.getNeedles()[prepared.getSecondAnchor()];
    const size_t anchorOffset = anchor.offset;
    const size_t secondOffset = second.offset;
    // With exactly two needles the anchors are all of them: a candidate that passed both
    // anchor checks has already been verified, so the verifier can be skipped entirely.
    const bool trivialVerify = prepared.getNeedleCount() == 2;
    const __m128i anchorValue = _mm_set1_epi8((char)anchor.data);
    const __m128i anchorMask = _mm_set1_epi8((char)anchor.mask);
    const __m128i secondValue = _mm_set1_epi8((char)second.data);
    const __m128i secondMask = _mm_set1_epi8((char)second.mask);

    size_t i = 0;
    bool vectorized = last >= 15;
    size_t maxVectorStart = 0;
    if(vectorized)
    {
        maxVectorStart = last - 15;
        if(VectorVerify && !trivialVerify)
        {
            if(datasize >= 31)
            {
                if(maxVectorStart > datasize - 31)
                    maxVectorStart = datasize - 31;
            }
            else
                vectorized = false;
        }
    }

    const size_t base = Collect ? outOffsets->size() : 0;
    size_t count = base;
    if(vectorized)
    {
        // Align the first load; the positions in front of it are checked one by one.
        size_t prologue = (size_t)(16 - ((uintptr_t)(data + anchorOffset) & 15)) & 15;
        size_t prologueEnd = prologue;
        if(prologueEnd > maxVectorStart + 1)
            prologueEnd = maxVectorStart + 1;
        for(; i < prologueEnd; i++)
        {
            if((data[i + anchorOffset] & anchor.mask) == anchor.data && (data[i + secondOffset] & second.mask) == second.data
               && (trivialVerify || patterfindVerifyScalar(prepared, data + i)))
            {
                if(!Collect)
                    return i;
                outOffsets->push_back(i);
                if(++count >= maxOut)
                    return count - base;
            }
        }

        for(; i <= maxVectorStart; i += 16)
        {
            __m128i first = _mm_loadu_si128((const __m128i*)(data + i + anchorOffset));
            __m128i other = _mm_loadu_si128((const __m128i*)(data + i + secondOffset));
            if(MaskedAnchor)
                first = _mm_and_si128(first, anchorMask);
            if(MaskedSecond)
                other = _mm_and_si128(other, secondMask);
            unsigned bits = (unsigned)_mm_movemask_epi8(_mm_and_si128(_mm_cmpeq_epi8(first, anchorValue), _mm_cmpeq_epi8(other, secondValue)));
            while(bits)
            {
                size_t position = i + patterfindCtz(bits);
                bits &= bits - 1;
                if(trivialVerify || (VectorVerify ? patterfindVerifySse2(prepared, data + position) : patterfindVerifyScalar(prepared, data + position)))
                {
                    if(!Collect)
                        return position;
                    outOffsets->push_back(position);
                    if(++count >= maxOut)
                        return count - base;
                }
            }
        }
    }

    for(; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchor.mask) == anchor.data && (data[i + secondOffset] & second.mask) == second.data
           && (trivialVerify || patterfindVerifyScalar(prepared, data + i)))
        {
            if(!Collect)
                return i;
            outOffsets->push_back(i);
            if(++count >= maxOut)
                break;
        }
    }
    return Collect ? count - base : (size_t)-1;
}

// Scans for a single anchor byte. Used for patterns that only have one constrained byte (the
// verifier then reduces to that same compare). Collect appends every hit to *outOffsets
// (stopping at maxOut) and returns the count appended; otherwise the first hit (or -1).
template<bool MaskedAnchor, bool Collect>
static size_t patterfindScanSse2Single(const PreparedPattern & prepared, const unsigned char* data, size_t last, std::vector<size_t>* outOffsets, size_t maxOut)
{
    const PatternNeedle & anchor = prepared.getNeedles()[prepared.getAnchor()];
    const size_t anchorOffset = anchor.offset;
    const __m128i anchorValue = _mm_set1_epi8((char)anchor.data);
    const __m128i anchorMask = _mm_set1_epi8((char)anchor.mask);

    size_t i = 0;
    const size_t base = Collect ? outOffsets->size() : 0;
    size_t count = base;
    if(last >= 15)
    {
        const size_t maxVectorStart = last - 15;
        size_t prologue = (size_t)(16 - ((uintptr_t)(data + anchorOffset) & 15)) & 15;
        if(prologue > maxVectorStart + 1)
            prologue = maxVectorStart + 1;
        for(; i < prologue; i++)
        {
            if((data[i + anchorOffset] & anchor.mask) == anchor.data)
            {
                if(!Collect)
                    return i;
                outOffsets->push_back(i);
                if(++count >= maxOut)
                    return count - base;
            }
        }
        for(; i <= maxVectorStart; i += 16)
        {
            __m128i bytes = _mm_loadu_si128((const __m128i*)(data + i + anchorOffset));
            if(MaskedAnchor)
                bytes = _mm_and_si128(bytes, anchorMask);
            unsigned bits = (unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(bytes, anchorValue));
            if(!Collect)
            {
                if(bits)
                    return i + patterfindCtz(bits);
            }
            else
            {
                while(bits)
                {
                    outOffsets->push_back(i + patterfindCtz(bits));
                    bits &= bits - 1;
                    if(++count >= maxOut)
                        return count - base;
                }
            }
        }
    }
    for(; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchor.mask) == anchor.data)
        {
            if(!Collect)
                return i;
            outOffsets->push_back(i);
            if(++count >= maxOut)
                break;
        }
    }
    return Collect ? count - base : (size_t)-1;
}

#endif // PATTERNFIND_SSE2

// Direct search for small buffers: preparing the needle lists costs more than just checking the
// positions, so the pattern is compared in place. Used for tiny data only.
static PATTERNFIND_NOINLINE size_t patterfindDirect(const unsigned char* data, size_t datasize, const vector<PatternByte>& pattern)
{
    const size_t size = pattern.size();
    if(size == 0 || datasize < size)
        return -1;

    // The same anchor choice as PreparedPattern: the highest offset literal byte, otherwise the
    // most specific partly masked byte.
    size_t anchorOffset = size;
    unsigned char anchorData = 0;
    unsigned char anchorMask = 0x00;
    for(size_t i = size; i--;)
    {
        if(pattern[i].mask == 0xFF)
        {
            anchorOffset = i;
            anchorData = pattern[i].data;
            anchorMask = pattern[i].mask;
            break;
        }
    }
    if(anchorOffset == size)
    {
        unsigned best = 0;
        for(size_t i = size; i--;)
        {
            const PatternByte & patternByte = pattern[i];
            if(patternByte.mask == 0x00)
                continue;
            unsigned bits = patterfindPopCount(patternByte.mask);
            if(bits > best)
            {
                best = bits;
                anchorOffset = i;
                anchorData = patternByte.data;
                anchorMask = patternByte.mask;
            }
        }
        if(anchorOffset == size) //only wildcards
            return -1;
    }

    const size_t last = datasize - size;
    for(size_t i = 0; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchorMask) != anchorData)
            continue;
        size_t j = 0;
        for(; j < size; j++)
        {
            const PatternByte & patternByte = pattern[j];
            if(patternByte.mask != 0x00 && (data[i + j] & patternByte.mask) != patternByte.data)
                break;
        }
        if(j == size)
            return i;
    }
    return -1;
}

} // namespace

#if defined(PATTERNFIND_SSE2)
// Runtime routing to the templated SSE2 kernels: masked anchors and the vector verifier are
// compile-time switches, collect mode appends to *outOffsets instead of returning the first hit.
template<bool Collect>
static size_t patterfindScanSse2Dispatch(const PreparedPattern & prepared, const unsigned char* data, size_t datasize, size_t last, std::vector<size_t>* outOffsets, size_t maxOut)
{
    const PatternNeedle* needles = prepared.getNeedles();
    const bool maskedAnchor = needles[prepared.getAnchor()].mask != 0xFF;
    if(prepared.hasSecond())
    {
        const bool maskedSecond = needles[prepared.getSecondAnchor()].mask != 0xFF;
        const bool vectorVerify = prepared.patternSize() <= PATTERNFIND_VERIFY_BYTES;
        if(maskedAnchor)
            return maskedSecond
                   ? (vectorVerify ? patterfindScanSse2Dual<true, true, true, Collect>(prepared, data, last, datasize, outOffsets, maxOut)
                      : patterfindScanSse2Dual<true, true, false, Collect>(prepared, data, last, datasize, outOffsets, maxOut))
                   : (vectorVerify ? patterfindScanSse2Dual<true, false, true, Collect>(prepared, data, last, datasize, outOffsets, maxOut)
                      : patterfindScanSse2Dual<true, false, false, Collect>(prepared, data, last, datasize, outOffsets, maxOut));
        return maskedSecond
               ? (vectorVerify ? patterfindScanSse2Dual<false, true, true, Collect>(prepared, data, last, datasize, outOffsets, maxOut)
                  : patterfindScanSse2Dual<false, true, false, Collect>(prepared, data, last, datasize, outOffsets, maxOut))
               : (vectorVerify ? patterfindScanSse2Dual<false, false, true, Collect>(prepared, data, last, datasize, outOffsets, maxOut)
                  : patterfindScanSse2Dual<false, false, false, Collect>(prepared, data, last, datasize, outOffsets, maxOut));
    }
    return maskedAnchor ? patterfindScanSse2Single<true, Collect>(prepared, data, last, outOffsets, maxOut)
           : patterfindScanSse2Single<false, Collect>(prepared, data, last, outOffsets, maxOut);
}
#endif // PATTERNFIND_SSE2

// outOffsets == nullptr: first match (or -1). Otherwise appends every match (at most maxOut
// entries in total) and returns how many were appended by this call.
static size_t patternfindPreparedScan(const PreparedPattern & prepared, const unsigned char* data, size_t datasize, std::vector<size_t>* outOffsets, size_t maxOut)
{
    const bool collect = outOffsets != nullptr;
    if(!prepared.canMatch() || datasize < prepared.patternSize())
        return collect ? 0 : (size_t)-1;
    const size_t last = datasize - prepared.patternSize();
    const PatternNeedle* needles = prepared.getNeedles();
    const size_t needleCount = prepared.getNeedleCount();

    // A single fully literal needle in first-match mode is exactly what std::find (SIMD memchr
    // on MSVC) is for. Collect mode uses the single-anchor kernels below instead: restarting
    // std::find for every match pays a call setup per occurrence.
    if(needleCount == 1 && needles[0].mask == 0xFF && !collect)
    {
        const size_t mid = needles[0].offset;
        const unsigned char* begin = data + mid;
        const unsigned char* end = data + last + mid + 1;
        const unsigned char* found = std::find(begin, end, needles[0].data);
        if(found == end)
            return (size_t)-1;
        return (size_t)(found - data) - mid;
    }
#if defined(PATTERNFIND_AVX2_DISPATCH)
    // AVX2 kernels (own translation unit, compiled with /arch:AVX2): twice the bytes per
    // iteration of the SSE2 kernels. The call and vzeroupper transition only pay off above a
    // few hundred bytes; below that the SSE2 kernels are just as fast. patternfindHasAvx2
    // caches the CPUID result, so the check is a single load after the first call.
    if(datasize >= 512 && patternfindHasAvx2())
    {
        PatternfindAvx2Params params;
        params.data = data;
        params.last = last;
        params.datasize = datasize;
        params.needles = needles;
        params.needleCount = needleCount;
        params.anchor = prepared.getAnchor();
        params.secondAnchor = prepared.getSecondAnchor();
        params.verifyData = prepared.getVerifyData();
        params.verifyMask = prepared.getVerifyMask();
        params.vectorVerify = prepared.patternSize() <= PATTERNFIND_VERIFY_BYTES;
        params.verifyTrivial = needleCount == 2;
        params.outOffsets = outOffsets;
        params.maxOut = maxOut;
        if(prepared.hasSecond())
            return patternfindScanAvx2Dual(params);
        return patternfindScanAvx2Single(params); // needleCount == 1: anchor is the only needle
    }
#endif
#if defined(PATTERNFIND_SSE2)
    return collect ? patterfindScanSse2Dispatch<true>(prepared, data, datasize, last, outOffsets, maxOut)
           : patterfindScanSse2Dispatch<false>(prepared, data, datasize, last, outOffsets, maxOut);
#else
    if(collect)
    {
        // No vector kernels on this target: restart the scalar first-match scan per hit.
        size_t cursor = 0;
        while(cursor <= last && outOffsets->size() < maxOut)
        {
            const size_t relative = patternfindPreparedScan(prepared, data + cursor, datasize - cursor, nullptr, 0);
            if(relative == (size_t)-1)
                break;
            outOffsets->push_back(cursor + relative);
            cursor += relative + 1; // also allow overlapping matches
        }
        return outOffsets->size();
    }
    return patterfindScanScalar(prepared, data, 0, last);
#endif
}

static size_t patternfindPrepared(const unsigned char* data, size_t datasize, const PreparedPattern& prepared)
{
    return patternfindPreparedScan(prepared, data, datasize, nullptr, 0);
}

size_t patternfind(const unsigned char* data, size_t datasize, const std::vector<PatternByte>& pattern)
{
    if(datasize <= 96)
        return patterfindDirect(data, datasize, pattern);
    PreparedPattern prepared(pattern);
    return patternfindPrepared(data, datasize, prepared);
}

void patternfindAll(const unsigned char* data, size_t datasize, const std::vector<PatternByte>& pattern, std::vector<size_t>& offsets, size_t maxresults)
{
    offsets.clear();
    if(maxresults == 0 || pattern.empty() || datasize < pattern.size())
        return;

    if(datasize <= 96)
    {
        size_t cursor = 0;
        while(cursor <= datasize - pattern.size() && offsets.size() < maxresults)
        {
            const size_t found = patterfindDirect(data + cursor, datasize - cursor, pattern);
            if(found == (size_t)-1)
                break;
            offsets.push_back(cursor + found);
            cursor += found + 1; //include overlapping matches
        }
        return;
    }

    PreparedPattern prepared(pattern);
    if(!prepared.canMatch())
        return;

    // One streaming pass collects every match (overlapping included). Restarting the scan
    // after each hit redoes the alignment prologue and kernel setup per occurrence, which
    // dominates when matches are dense; the collect kernels just continue down the buffer.
    offsets.reserve(maxresults < ((size_t)1 << 20) ? maxresults : ((size_t)1 << 20));
    patternfindPreparedScan(prepared, data, datasize, &offsets, maxresults);
}

// Parallel collect thresholds: below 16 MiB a sequential AVX2 scan finishes in well under a
// millisecond and thread launch (~0.3 ms) would dominate; chunks are kept at 4 MiB or larger
// so the per-thread kernel setup stays negligible next to the scan itself.
static const size_t PATTERNFIND_PARALLEL_MIN = (size_t)16 * 1024 * 1024;
static const size_t PATTERNFIND_PARALLEL_CHUNK = (size_t)4 * 1024 * 1024;

static unsigned patternfindResolveThreads(size_t datasize, size_t requested)
{
    if(datasize < PATTERNFIND_PARALLEL_MIN)
        return 1;

    unsigned threads;
    if(requested != 0 && requested != 1)
    {
        threads = (unsigned)min(requested, (size_t)64);
    }
    else if(requested == 1)
    {
        return 1;
    }
    else
    {
        // Environment override, parsed once: X64DBG_PATTERNFIND_THREADS=1 forces the
        // sequential kernel (useful to A/B or to work around thread restrictions).
        static const unsigned envThreads = []()
        {
            char buffer[16] = "";
            const char* text = nullptr;
#if defined(_MSC_VER)
            size_t required = 0;
            if(getenv_s(&required, buffer, sizeof(buffer), "X64DBG_PATTERNFIND_THREADS") != 0 || !buffer[0])
                return 0u;
            text = buffer;
#else
            text = getenv("X64DBG_PATTERNFIND_THREADS");
            if(!text || !*text)
                return 0u;
#endif
            char* end = nullptr;
            long value = strtol(text, &end, 10);
            if(end == text || value < 1)
                return 0u;
            if(value > 64)
                value = 64;
            return (unsigned)value;
        }();

        if(envThreads)
        {
            threads = envThreads;
        }
        else
        {
            threads = std::thread::hardware_concurrency();
            if(threads == 0)
                threads = 4;
            if(threads > 16)
                threads = 16;
        }
    }

    while(threads > 1 && datasize / threads < PATTERNFIND_PARALLEL_CHUNK)
        threads--;
    return threads;
}

unsigned patternfindSearchThreadCount(size_t datasize)
{
    return patternfindResolveThreads(datasize, 0);
}

void patternfindAllParallel(const unsigned char* data, size_t datasize, const std::vector<PatternByte> & pattern, std::vector<size_t> & offsets, size_t maxresults, size_t threadCount)
{
    offsets.clear();
    if(maxresults == 0 || pattern.empty() || datasize < pattern.size())
        return;

    const unsigned threads = patternfindResolveThreads(datasize, threadCount);
    if(threads <= 1)
    {
        patternfindAll(data, datasize, pattern, offsets, maxresults);
        return;
    }

    PreparedPattern prepared(pattern);
    if(!prepared.canMatch())
        return;

    const size_t patSize = pattern.size();
    const size_t matchStarts = datasize - patSize + 1;

    // Work-queue of chunks (16 per worker): many small chunks balance hybrid P/E-core
    // machines and bound the overshoot when maxresults is reached early. A chunk scans the
    // slice [begin, end + patSize) so matches starting in the last patSize-1 bytes of the
    // chunk are seen whole; the prepared scan's own last-start bound keeps reported matches
    // inside [begin, end), so chunks never double-report and the merge order is sequential.
    size_t chunkSize = (matchStarts + (size_t)threads * 16 - 1) / ((size_t)threads * 16);
    chunkSize = (chunkSize + 0xFFF) & ~(size_t)0xFFF;
    if(chunkSize < (size_t)256 * 1024)
        chunkSize = (size_t)256 * 1024;
    if(patSize > chunkSize && patSize < matchStarts)
        chunkSize = patSize; // keep slice overlap (patSize per chunk) negligible
    if(chunkSize == 0)
        chunkSize = 0x1000;

    struct alignas(64) Chunk
    {
        size_t begin = 0;
        size_t end = 0; // exclusive bound for match starts
        std::vector<size_t> offsets;
        bool done = false; // scanned successfully
        bool failed = false; // scan threw; must be re-run on the calling thread
    };
    std::vector<Chunk> chunks;
    for(size_t begin = 0; begin < matchStarts; begin += chunkSize)
    {
        Chunk chunk;
        chunk.begin = begin;
        chunk.end = min(begin + chunkSize, matchStarts);
        chunks.push_back(std::move(chunk));
    }
    if(chunks.empty())
        return;

    auto scanChunk = [&](Chunk & chunk)
    {
        const size_t sliceEnd = min(datasize, chunk.end + patSize - 1);
        chunk.offsets.clear();
        patternfindPreparedScan(prepared, data + chunk.begin, sliceEnd - chunk.begin, &chunk.offsets, maxresults);
        for(size_t & offset : chunk.offsets)
            offset += chunk.begin;
        chunk.done = true;
    };

    // Watermark early exit: once the completed chunk prefix alone reaches maxresults, the
    // in-order result set is final and unstarted chunks are skipped (in-flight chunks still
    // finish; the merge truncates). This keeps dense-match/small-cap searches from scanning
    // the whole buffer, like the sequential kernel's early stop.
    std::atomic<size_t> nextChunk(0);
    std::atomic<bool> stopRequested(false);
    std::mutex watermarkMutex;
    std::vector<char> chunkFinished(chunks.size(), 0);
    std::vector<size_t> chunkFound(chunks.size(), 0);
    size_t watermark = 0;
    size_t watermarkFound = 0;

    auto workerBody = [&]()
    {
        while(!stopRequested.load(std::memory_order_relaxed))
        {
            size_t index = nextChunk.fetch_add(1, std::memory_order_relaxed);
            if(index >= chunks.size())
                break;
            Chunk & chunk = chunks[index];
            bool scanned = false;
            try
            {
                scanChunk(chunk);
                scanned = true;
            }
            catch(...)
            {
                // Re-run on the calling thread after the join; the watermark stalls here
                // (conservative) until then.
                chunk.failed = true;
            }
            if(scanned)
            {
                std::lock_guard<std::mutex> lock(watermarkMutex);
                chunkFinished[index] = 1;
                chunkFound[index] = chunk.offsets.size();
                while(watermark < chunks.size() && chunkFinished[watermark])
                {
                    watermarkFound += chunkFound[watermark];
                    watermark++;
                }
                if(watermarkFound >= maxresults)
                    stopRequested.store(true, std::memory_order_relaxed);
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(threads);
    for(unsigned i = 1; i < threads; i++)
    {
        try
        {
            workers.emplace_back(workerBody);
        }
        catch(...)
        {
            break; // fewer workers; the calling thread still drains the queue
        }
    }

    workerBody();
    for(auto & worker : workers)
    {
        if(worker.joinable())
            worker.join();
    }
    // Chunks never started (early stop) stay empty and contribute nothing to the merge;
    // only chunks whose scan threw are re-run here (exceptions propagate to the caller,
    // matching the sequential kernel's behaviour).
    for(auto & chunk : chunks)
    {
        if(chunk.failed)
            scanChunk(chunk);
    }

    offsets.reserve(min(maxresults, (size_t)1 << 20));
    for(auto & chunk : chunks)
    {
        for(size_t offset : chunk.offsets)
        {
            if(offsets.size() >= maxresults)
                return;
            offsets.push_back(offset);
        }
    }
}

