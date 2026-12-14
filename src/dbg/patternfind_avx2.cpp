// AVX2 scan kernels. This translation unit is compiled with /arch:AVX2 (per-file, see
// cmake/VSFlags.cmake); patternfind.cpp keeps the default baseline and only calls here
// after patternfindHasAvx2() returned true. The kernel is one noinline call per search,
// and _mm256_zeroupper() runs before every return so the SSE2 caller never inherits dirty
// upper YMM state. Without /arch:AVX2 MSVC generates much worse code for these bodies
// (broadcast constants spilled, vzeroupper transitions inside the loop - measured slower
// than the SSE2 kernel), so patternfindHasAvx2() also reports false when __AVX2__ is not
// defined and the caller stays on the SSE2 path.
#if defined(_MSC_VER) && !defined(__clang__)
#include "patternfind_avx2.h"
#include <immintrin.h>
#include <intrin.h>

namespace
{

__forceinline size_t avx2Ctz(unsigned value)
{
    unsigned long index;
    _BitScanForward(&index, value);
    return (size_t)index;
}

__forceinline bool avx2VerifyScalar(const PatternfindAvx2Params & params, const unsigned char* candidate)
{
    for(size_t i = 0; i < params.needleCount; i++)
    {
        const PatternfindAvx2Needle & needle = params.needles[i];
        if((candidate[needle.offset] & needle.mask) != needle.data)
            return false;
    }
    return true;
}

// Caller guarantees at least 16 readable bytes at the candidate.
__forceinline bool avx2VerifySse2(const PatternfindAvx2Params & params, const unsigned char* candidate)
{
    const __m128i value = _mm_loadu_si128((const __m128i*)params.verifyData);
    const __m128i mask = _mm_loadu_si128((const __m128i*)params.verifyMask);
    const __m128i bytes = _mm_loadu_si128((const __m128i*)candidate);
    const __m128i equal = _mm_cmpeq_epi8(_mm_and_si128(bytes, mask), value);
    return (unsigned)_mm_movemask_epi8(equal) == 0xFFFFu;
}

template<bool MaskedAnchor, bool MaskedSecond, bool VectorVerify, bool Collect>
__forceinline size_t avx2ScanDual(const PatternfindAvx2Params & params)
{
    const unsigned char* data = params.data;
    const size_t last = params.last;
    const PatternfindAvx2Needle & anchor = params.needles[params.anchor];
    const PatternfindAvx2Needle & second = params.needles[params.secondAnchor];
    const size_t anchorOffset = anchor.offset;
    const size_t secondOffset = second.offset;
    const bool trivialVerify = params.verifyTrivial;
    const __m256i anchorValue = _mm256_set1_epi8((char)anchor.data);
    const __m256i anchorMask = _mm256_set1_epi8((char)anchor.mask);
    const __m256i secondValue = _mm256_set1_epi8((char)second.data);
    const __m256i secondMask = _mm256_set1_epi8((char)second.mask);

    size_t i = 0;
    bool vectorized = last >= 31;
    size_t maxVectorStart = 0;
    if(vectorized)
    {
        maxVectorStart = last - 31;
        if(VectorVerify && !trivialVerify)
        {
            // The vector verifier reads 16 bytes at the candidate; the last candidate of a
            // block starts at maxVectorStart + 31, so keep 15 bytes of slack to datasize.
            if(params.datasize >= 47)
            {
                if(maxVectorStart > params.datasize - 47)
                    maxVectorStart = params.datasize - 47;
            }
            else
                vectorized = false;
        }
    }

    size_t result = (size_t)-1;
    const size_t base = Collect ? params.outOffsets->size() : 0;
    size_t count = base;
    if(vectorized)
    {
        // Align the first load; positions in front of it are checked one by one.
        size_t prologue = (size_t)(32 - ((uintptr_t)(data + anchorOffset) & 31)) & 31;
        size_t prologueEnd = prologue;
        if(prologueEnd > maxVectorStart + 1)
            prologueEnd = maxVectorStart + 1;
        for(; i < prologueEnd; i++)
        {
            if((data[i + anchorOffset] & anchor.mask) == anchor.data && (data[i + secondOffset] & second.mask) == second.data
               && (trivialVerify || avx2VerifyScalar(params, data + i)))
            {
                if(!Collect)
                {
                    result = i;
                    goto done;
                }
                params.outOffsets->push_back(i);
                if(++count >= params.maxOut)
                    goto done;
            }
        }

        for(; i <= maxVectorStart; i += 32)
        {
            __m256i first = _mm256_loadu_si256((const __m256i*)(data + i + anchorOffset));
            __m256i other = _mm256_loadu_si256((const __m256i*)(data + i + secondOffset));
            if(MaskedAnchor)
                first = _mm256_and_si256(first, anchorMask);
            if(MaskedSecond)
                other = _mm256_and_si256(other, secondMask);
            unsigned bits = (unsigned)_mm256_movemask_epi8(_mm256_and_si256(_mm256_cmpeq_epi8(first, anchorValue), _mm256_cmpeq_epi8(other, secondValue)));
            while(bits)
            {
                size_t position = i + avx2Ctz(bits);
                bits &= bits - 1;
                if(trivialVerify || (VectorVerify ? avx2VerifySse2(params, data + position) : avx2VerifyScalar(params, data + position)))
                {
                    if(!Collect)
                    {
                        result = position;
                        goto done;
                    }
                    params.outOffsets->push_back(position);
                    if(++count >= params.maxOut)
                        goto done;
                }
            }
        }
    }

    for(; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchor.mask) == anchor.data && (data[i + secondOffset] & second.mask) == second.data
           && (trivialVerify || avx2VerifyScalar(params, data + i)))
        {
            if(!Collect)
            {
                result = i;
                break;
            }
            params.outOffsets->push_back(i);
            if(++count >= params.maxOut)
                break;
        }
    }

done:
    _mm256_zeroupper();
    return Collect ? count - base : result;
}

// Single-needle scan (needleCount == 1): a match is exactly an anchor hit, no verifier.
template<bool MaskedAnchor, bool Collect>
__forceinline size_t avx2ScanSingle(const PatternfindAvx2Params & params)
{
    const unsigned char* data = params.data;
    const size_t last = params.last;
    const PatternfindAvx2Needle & anchor = params.needles[params.anchor];
    const size_t anchorOffset = anchor.offset;
    const __m256i anchorValue = _mm256_set1_epi8((char)anchor.data);
    const __m256i anchorMask = _mm256_set1_epi8((char)anchor.mask);

    size_t i = 0;
    size_t result = (size_t)-1;
    const size_t base = Collect ? params.outOffsets->size() : 0;
    size_t count = base;
    bool vectorized = last >= 31;
    size_t maxVectorStart = vectorized ? last - 31 : 0;
    if(vectorized)
    {
        size_t prologue = (size_t)(32 - ((uintptr_t)(data + anchorOffset) & 31)) & 31;
        if(prologue > maxVectorStart + 1)
            prologue = maxVectorStart + 1;
        for(; i < prologue; i++)
        {
            if((data[i + anchorOffset] & anchor.mask) == anchor.data)
            {
                if(!Collect)
                {
                    result = i;
                    goto done;
                }
                params.outOffsets->push_back(i);
                if(++count >= params.maxOut)
                    goto done;
            }
        }
        for(; i <= maxVectorStart; i += 32)
        {
            __m256i bytes = _mm256_loadu_si256((const __m256i*)(data + i + anchorOffset));
            if(MaskedAnchor)
                bytes = _mm256_and_si256(bytes, anchorMask);
            unsigned bits = (unsigned)_mm256_movemask_epi8(_mm256_cmpeq_epi8(bytes, anchorValue));
            if(!Collect)
            {
                if(bits)
                {
                    result = i + avx2Ctz(bits);
                    goto done;
                }
            }
            else
            {
                while(bits)
                {
                    params.outOffsets->push_back(i + avx2Ctz(bits));
                    bits &= bits - 1;
                    if(++count >= params.maxOut)
                        goto done;
                }
            }
        }
    }
    for(; i <= last; i++)
    {
        if((data[i + anchorOffset] & anchor.mask) == anchor.data)
        {
            if(!Collect)
            {
                result = i;
                break;
            }
            params.outOffsets->push_back(i);
            if(++count >= params.maxOut)
                break;
        }
    }

done:
    _mm256_zeroupper();
    return Collect ? count - base : result;
}

bool detectAvx2()
{
    int info[4];
    __cpuid(info, 1);
    if((info[2] & (1 << 27)) == 0 || (info[2] & (1 << 28)) == 0) // OSXSAVE, AVX
        return false;
    unsigned long long xcr0 = _xgetbv(0);
    if((xcr0 & 6) != 6) // XMM + YMM state
        return false;
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << 5)) != 0; // AVX2
}

} // namespace

bool patternfindHasAvx2()
{
#if defined(__AVX2__)
    static const bool hasAvx2 = detectAvx2();
    return hasAvx2;
#else
    return false; // built without /arch:AVX2 (see cmake/VSFlags.cmake)
#endif
}

size_t patternfindScanAvx2Dual(const PatternfindAvx2Params & params)
{
    const bool maskedAnchor = params.needles[params.anchor].mask != 0xFF;
    const bool maskedSecond = params.needles[params.secondAnchor].mask != 0xFF;
    if(params.outOffsets != nullptr) // collect
    {
        if(maskedAnchor)
            return maskedSecond
                   ? (params.vectorVerify ? avx2ScanDual<true, true, true, true>(params)
                      : avx2ScanDual<true, true, false, true>(params))
                   : (params.vectorVerify ? avx2ScanDual<true, false, true, true>(params)
                      : avx2ScanDual<true, false, false, true>(params));
        return maskedSecond
               ? (params.vectorVerify ? avx2ScanDual<false, true, true, true>(params)
                  : avx2ScanDual<false, true, false, true>(params))
               : (params.vectorVerify ? avx2ScanDual<false, false, true, true>(params)
                  : avx2ScanDual<false, false, false, true>(params));
    }
    if(maskedAnchor)
        return maskedSecond
               ? (params.vectorVerify ? avx2ScanDual<true, true, true, false>(params)
                  : avx2ScanDual<true, true, false, false>(params))
               : (params.vectorVerify ? avx2ScanDual<true, false, true, false>(params)
                  : avx2ScanDual<true, false, false, false>(params));
    return maskedSecond
           ? (params.vectorVerify ? avx2ScanDual<false, true, true, false>(params)
              : avx2ScanDual<false, true, false, false>(params))
           : (params.vectorVerify ? avx2ScanDual<false, false, true, false>(params)
              : avx2ScanDual<false, false, false, false>(params));
}

size_t patternfindScanAvx2Single(const PatternfindAvx2Params & params)
{
    const bool maskedAnchor = params.needles[params.anchor].mask != 0xFF;
    if(params.outOffsets != nullptr)
        return maskedAnchor ? avx2ScanSingle<true, true>(params) : avx2ScanSingle<false, true>(params);
    return maskedAnchor ? avx2ScanSingle<true, false>(params) : avx2ScanSingle<false, false>(params);
}
#else
// Non-MSVC builds never dispatch here (PATTERNFIND_AVX2_DISPATCH is MSVC-only); provide
// inert definitions so this translation unit still links.
#include "patternfind_avx2.h"

bool patternfindHasAvx2()
{
    return false;
}

size_t patternfindScanAvx2Dual(const PatternfindAvx2Params &)
{
    return (size_t)-1;
}

size_t patternfindScanAvx2Single(const PatternfindAvx2Params &)
{
    return (size_t)-1;
}
#endif // _MSC_VER && !__clang__
