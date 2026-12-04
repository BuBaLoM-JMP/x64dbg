#include "patternfind.h"
#include <vector>
#include <algorithm>
#include <memory>
#include <cstring>

// The x64 build always has SSE2 and the x86 build has it as long as the compiler is allowed to
// emit it (/arch:SSE2, which is the MSVC default). Everything below has a scalar fallback, so the
// file still compiles and runs for any other target.
#if defined(_M_X64) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#define PATTERNFIND_SSE2
#include <emmintrin.h>
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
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
// wildcard (ignored) and everything else is a partially masked (nibble) byte.
struct PatternNeedle
{
    unsigned char data;
    unsigned char mask;
    size_t offset;
};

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
template<bool MaskedAnchor, bool MaskedSecond, bool VectorVerify>
static size_t patterfindScanSse2Dual(const PreparedPattern & prepared, const unsigned char* data, size_t last, size_t datasize)
{
    const PatternNeedle & anchor = prepared.getNeedles()[prepared.getAnchor()];
    const PatternNeedle & second = prepared.getNeedles()[prepared.getSecondAnchor()];
    const size_t anchorOffset = anchor.offset;
    const size_t secondOffset = second.offset;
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
        if(VectorVerify)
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
               && patterfindVerifyScalar(prepared, data + i))
                return i;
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
                if(VectorVerify ? patterfindVerifySse2(prepared, data + position) : patterfindVerifyScalar(prepared, data + position))
                    return position;
            }
        }
    }
    return patterfindScanScalar(prepared, data, i, last);
}

// Scans for a single anchor byte. Used for patterns that only have one constrained byte (the
// verifier then reduces to that same compare).
template<bool MaskedAnchor>
static size_t patterfindScanSse2Single(const PreparedPattern & prepared, const unsigned char* data, size_t last, size_t datasize)
{
    const PatternNeedle & anchor = prepared.getNeedles()[prepared.getAnchor()];
    const size_t anchorOffset = anchor.offset;
    const __m128i anchorValue = _mm_set1_epi8((char)anchor.data);
    const __m128i anchorMask = _mm_set1_epi8((char)anchor.mask);

    size_t i = 0;
    if(last >= 15)
    {
        const size_t maxVectorStart = last - 15;
        size_t prologue = (size_t)(16 - ((uintptr_t)(data + anchorOffset) & 15)) & 15;
        if(prologue > maxVectorStart + 1)
            prologue = maxVectorStart + 1;
        for(; i < prologue; i++)
        {
            if((data[i + anchorOffset] & anchor.mask) == anchor.data)
                return i;
        }
        for(; i <= maxVectorStart; i += 16)
        {
            __m128i bytes = _mm_loadu_si128((const __m128i*)(data + i + anchorOffset));
            if(MaskedAnchor)
                bytes = _mm_and_si128(bytes, anchorMask);
            unsigned bits = (unsigned)_mm_movemask_epi8(_mm_cmpeq_epi8(bytes, anchorValue));
            if(bits)
                return i + patterfindCtz(bits);
        }
    }
    for(; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchor.mask) == anchor.data)
            return i;
    }
    return -1;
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

static size_t patternfindPrepared(const unsigned char* data, size_t datasize, const PreparedPattern& prepared)
{
    if(!prepared.canMatch() || datasize < prepared.patternSize())
        return (size_t)-1;
    const size_t last = datasize - prepared.patternSize();
    const PatternNeedle* needles = prepared.getNeedles();
    const size_t needleCount = prepared.getNeedleCount();
    if(needleCount == 1 && needles[0].mask == 0xFF)
    {
        const size_t mid = needles[0].offset;
        const unsigned char* begin = data + mid;
        const unsigned char* end = data + last + mid + 1;
        const unsigned char* found = std::find(begin, end, needles[0].data);
        if(found == end)
            return (size_t)-1;
        return (size_t)(found - data) - mid;
    }
#if defined(PATTERNFIND_SSE2)
    const bool maskedAnchor = needles[prepared.getAnchor()].mask != 0xFF;
    if(prepared.hasSecond())
    {
        const bool maskedSecond = needles[prepared.getSecondAnchor()].mask != 0xFF;
        const bool vectorVerify = prepared.patternSize() <= PATTERNFIND_VERIFY_BYTES;
        if(maskedAnchor)
            return maskedSecond
                   ? (vectorVerify ? patterfindScanSse2Dual<true, true, true>(prepared, data, last, datasize)
                      : patterfindScanSse2Dual<true, true, false>(prepared, data, last, datasize))
                   : (vectorVerify ? patterfindScanSse2Dual<true, false, true>(prepared, data, last, datasize)
                      : patterfindScanSse2Dual<true, false, false>(prepared, data, last, datasize));
        return maskedSecond
               ? (vectorVerify ? patterfindScanSse2Dual<false, true, true>(prepared, data, last, datasize)
                  : patterfindScanSse2Dual<false, true, false>(prepared, data, last, datasize))
               : (vectorVerify ? patterfindScanSse2Dual<false, false, true>(prepared, data, last, datasize)
                  : patterfindScanSse2Dual<false, false, false>(prepared, data, last, datasize));
    }
    return maskedAnchor ? patterfindScanSse2Single<true>(prepared, data, last, datasize)
           : patterfindScanSse2Single<false>(prepared, data, last, datasize);
#else
    return patterfindScanScalar(prepared, data, 0, last);
#endif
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

    // Keep one prepared object and advance over the buffer. patternfind() rebuilds
    // preparation state for each occurrence; this loop avoids that repeated setup.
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
    const size_t patternSize = prepared.patternSize();
    size_t cursor = 0;
    while(cursor <= datasize - patternSize && offsets.size() < maxresults)
    {
        const size_t relative = patternfindPrepared(data + cursor, datasize - cursor, prepared);
        if(relative == (size_t)-1)
            break;
        const size_t match = cursor + relative;
        offsets.push_back(match);
        cursor = match + 1; //also allow overlapping matches
    }
}

