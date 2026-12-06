#pragma once

// Parallel loader for the debugger database JSON.
//
// Parsing the database is the most expensive part of DbLoad: a large database
// (hundreds of thousands of xrefs) produces a 30-100 MB document, and almost all
// of it is one huge array ("xrefs"). Jansson parses that single-threaded, so the
// cost grows linearly with the database size.
//
// This loader scans the document, splits the large top-level arrays at element
// boundaries and parses the resulting fragments on several threads, then merges
// them into one jansson value. The result is semantically identical to
// json_loadb() over the whole document - the fragments are validated by jansson
// itself, nothing is interpreted here.
//
// Any deviation from the expected shape (root is not an object, unexpected
// token, unterminated string, escaped key, failed fragment parse, ...) makes
// load() return nullptr, and the caller falls back to the regular
// single-threaded parse.

#include "jansson_x64dbg.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace JsonParallel
{
    // Arrays smaller than this are not worth splitting; fragments aim for this size.
    constexpr size_t MinParallelArrayBytes = 4u * 1024u * 1024u;
    constexpr size_t TargetChunkBytes = 2u * 1024u * 1024u;
    constexpr size_t MaxThreads = 24;
    // Chunk size for the streaming loader: small enough to keep the peak tree
    // memory low, large enough to amortize the thread hand-off.
    constexpr size_t StreamingChunkBytes = 1u * 1024u * 1024u;
    // Chunk size for the direct (non-jansson) loader: the parsed values are kept
    // in flight, so this is bounded by worker count * chunk value memory.
    constexpr size_t DirectChunkBytes = 2u * 1024u * 1024u;
    constexpr size_t DirectMaxWorkers = 12;
    // Below this many bytes of parallel work the thread hand-off costs more than
    // it saves.
    constexpr size_t MinBytesPerThread = 2u * 1024u * 1024u;

    struct Stats
    {
        size_t chunks = 0;
        size_t threads = 0;
        size_t parallelBytes = 0;
        size_t serialBytes = 0;
    };

    struct Element
    {
        size_t begin;
        size_t end;
    };

    struct Member
    {
        size_t keyBegin;   // position of the opening quote
        size_t keyEnd;     // position after the closing quote
        size_t valueBegin;
        size_t valueEnd;
        bool escapedKey;
        std::vector<Element> elements; // filled only for deferred array members
        bool elementsScanned = false;
    };

    inline void skipWhitespace(const char* data, size_t size, size_t & pos)
    {
        while(pos < size)
        {
            const char c = data[pos];
            if(c != ' ' && c != '\t' && c != '\r' && c != '\n')
                break;
            pos++;
        }
    }

    // pos points at the opening quote; on success pos is one past the closing quote.
    // Uses memchr (SIMD) to jump between the quote/backslash candidates: a large
    // database document is hundreds of megabytes of short strings, and scanning
    // them byte by byte in scanValue dominated document setup.
    inline bool scanString(const char* data, size_t size, size_t & pos, bool* escaped = nullptr)
    {
        if(pos >= size || data[pos] != '"')
            return false;
        pos++;
        while(pos < size)
        {
            const char* quote = static_cast<const char*>(memchr(data + pos, '"', size - pos));
            if(!quote)
                return false;
            const char* slash = static_cast<const char*>(memchr(data + pos, '\\', size_t(quote - (data + pos))));
            if(!slash)
            {
                pos = size_t(quote - data) + 1;
                return true;
            }
            if(escaped)
                *escaped = true;
            pos = size_t(slash - data) + 1; // at the escaped character
            if(pos >= size)
                return false;
            pos++; // skip it (it may be an escaped quote)
        }
        return false;
    }

    // pos points at the first byte of a value; on success pos is one past the value.
    inline bool scanValue(const char* data, size_t size, size_t & pos)
    {
        if(pos >= size)
            return false;
        const char first = data[pos];
        if(first == '"')
            return scanString(data, size, pos);
        if(first != '{' && first != '[')
        {
            // number / true / false / null
            const size_t start = pos;
            while(pos < size)
            {
                const char c = data[pos];
                if(c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
                    break;
                pos++;
            }
            return pos > start;
        }

        size_t depth = 0;
        while(pos < size)
        {
            const char c = data[pos];
            if(c == '"')
            {
                if(!scanString(data, size, pos))
                    return false;
                continue;
            }
            if(c == '{' || c == '[')
            {
                depth++;
                pos++;
                continue;
            }
            if(c == '}' || c == ']')
            {
                pos++;
                if(--depth == 0)
                    return true;
                continue;
            }
            pos++;
        }
        return false;
    }

    inline bool scanArrayElements(const char* data, size_t size, size_t begin, size_t end, std::vector<Element> & elements, size_t* outEnd = nullptr);

    // Splits the root object into top-level members. When deferredKeys are given,
    // matching array members are split into elements in the same pass (their
    // elements are stored in the Member), which saves a second full scan of the
    // document when the streaming loader later consumes those tables.
    inline bool scanRootMembers(const char* data, size_t size, std::vector<Member> & members,
                                const char* const* deferredKeys = nullptr, size_t deferredCount = 0)
    {
        members.clear();
        size_t pos = 0;
        skipWhitespace(data, size, pos);
        if(pos >= size || data[pos] != '{')
            return false;
        pos++;

        for(;;)
        {
            skipWhitespace(data, size, pos);
            if(pos < size && data[pos] == '}')
                return true;

            Member member = {};
            member.keyBegin = pos;
            member.escapedKey = false;
            if(!scanString(data, size, pos, &member.escapedKey))
                return false;
            member.keyEnd = pos;

            skipWhitespace(data, size, pos);
            if(pos >= size || data[pos] != ':')
                return false;
            pos++;

            skipWhitespace(data, size, pos);
            member.valueBegin = pos;

            bool deferredArray = false;
            if(deferredKeys && !member.escapedKey && pos < size && data[pos] == '[')
            {
                const size_t keyLength = member.keyEnd - member.keyBegin - 2;
                for(size_t i = 0; i < deferredCount; i++)
                {
                    if(strlen(deferredKeys[i]) == keyLength &&
                       memcmp(data + member.keyBegin + 1, deferredKeys[i], keyLength) == 0)
                    {
                        deferredArray = true;
                        break;
                    }
                }
            }

            if(deferredArray)
            {
                if(!scanArrayElements(data, size, pos, size, member.elements, &member.valueEnd))
                    return false;
                member.elementsScanned = true;
                pos = member.valueEnd;
            }
            else
            {
                if(!scanValue(data, size, pos))
                    return false;
                member.valueEnd = pos;
            }
            members.push_back(std::move(member));

            skipWhitespace(data, size, pos);
            if(pos >= size)
                return false;
            if(data[pos] == ',')
            {
                pos++;
                continue;
            }
            if(data[pos] == '}')
                return true;
            return false;
        }
    }

    // Splits an array span (including brackets) into its elements.
    inline bool scanArrayElements(const char* data, size_t size, size_t begin, size_t end, std::vector<Element> & elements, size_t* outEnd)
    {
        elements.clear();
        size_t pos = begin;
        if(pos >= end || data[pos] != '[')
            return false;
        pos++;

        for(;;)
        {
            skipWhitespace(data, end, pos);
            if(pos < end && data[pos] == ']')
            {
                if(outEnd)
                    *outEnd = pos + 1;
                return true;
            }

            Element element = {};
            element.begin = pos;
            if(!scanValue(data, end, pos))
                return false;
            element.end = pos;
            elements.push_back(element);

            skipWhitespace(data, end, pos);
            if(pos >= end)
                return false;
            if(data[pos] == ',')
            {
                pos++;
                continue;
            }
            if(data[pos] == ']')
            {
                if(outEnd)
                    *outEnd = pos + 1;
                return true;
            }
            return false;
        }
    }

    // Cursor for the direct table parsers. It intentionally accepts only the
    // canonical shapes produced by this build and by upstream (fixed member
    // order, quoted hex values, simple escapes). Anything else makes the caller
    // fall back to the jansson tree path, so correctness never depends on this
    // parser being a complete JSON implementation.
    struct DirectCursor
    {
        const char* data = nullptr;
        size_t limit = 0;
        size_t pos = 0;

        void skipWs()
        {
            skipWhitespace(data, limit, pos);
        }

        bool consume(char expected)
        {
            skipWs();
            if(pos >= limit || data[pos] != expected)
                return false;
            pos++;
            return true;
        }

        bool consumeLiteral(const char* literal)
        {
            skipWs();
            const size_t length = strlen(literal);
            if(pos > limit || limit - pos < length || memcmp(data + pos, literal, length) != 0)
                return false;
            pos += length;
            return true;
        }

        // Consumes `"key":`.
        bool member(const char* key)
        {
            skipWs();
            if(pos >= limit || data[pos] != '"')
                return false;
            pos++;
            for(const char* p = key; *p; p++)
            {
                if(pos >= limit || data[pos] != *p)
                    return false;
                pos++;
            }
            if(pos >= limit || data[pos] != '"')
                return false;
            pos++;
            return consume(':');
        }

        bool parseString(std::string & out)
        {
            out.clear();
            skipWs();
            if(pos >= limit || data[pos] != '"')
                return false;
            pos++;
            while(pos < limit)
            {
                const auto c = static_cast<unsigned char>(data[pos++]);
                if(c == '"')
                    return true;
                if(c < 0x20)
                    return false;
                if(c != '\\')
                {
                    out.push_back(char(c));
                    continue;
                }
                if(pos >= limit)
                    return false;
                switch(data[pos++])
                {
                case '"':
                    out.push_back('"');
                    break;
                case '\\':
                    out.push_back('\\');
                    break;
                case '/':
                    out.push_back('/');
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                default:
                    return false; // \uXXXX and anything else: use the fallback
                }
            }
            return false;
        }

        bool parseHex(unsigned long long & value)
        {
            value = 0;
            skipWs();
            if(pos >= limit || data[pos] != '"')
                return false;
            pos++;
            if(limit - pos < 3 || data[pos] != '0' || (data[pos + 1] != 'x' && data[pos + 1] != 'X'))
                return false;
            pos += 2;
            bool any = false;
            while(pos < limit)
            {
                const char c = data[pos];
                if(c == '"')
                {
                    pos++;
                    return any;
                }
                unsigned digit;
                if(c >= '0' && c <= '9')
                    digit = unsigned(c - '0');
                else if(c >= 'a' && c <= 'f')
                    digit = unsigned(c - 'a' + 10);
                else if(c >= 'A' && c <= 'F')
                    digit = unsigned(c - 'A' + 10);
                else
                    return false;
                value = (value << 4) | digit;
                any = true;
                pos++;
            }
            return false;
        }

        bool parseBool(bool & value)
        {
            if(consumeLiteral("true"))
            {
                value = true;
                return true;
            }
            if(consumeLiteral("false"))
            {
                value = false;
                return true;
            }
            return false;
        }

        bool finish()
        {
            skipWs();
            return pos == limit;
        }
    };

    struct ArrayPlan
    {
        size_t memberIndex = 0;
        size_t firstChunk = 0;
        size_t chunkCount = 0;
    };

    struct Chunk
    {
        std::string text; // "[element,element,...]"
        JSON array = nullptr;
        bool ok = false;
    };

    inline unsigned threadCount(size_t chunkCount, size_t workBytes = 0)
    {
        auto hardware = std::thread::hardware_concurrency();
        if(hardware == 0)
            hardware = 1;
        size_t wanted = std::min<size_t>({ size_t(hardware), MaxThreads, chunkCount });
        if(workBytes)
            wanted = std::min<size_t>(wanted, std::max<size_t>(1, workBytes / MinBytesPerThread));
        return unsigned(std::max<size_t>(1, wanted));
    }

    inline void runChunks(std::vector<Chunk> & chunks, unsigned threads)
    {
        std::atomic<size_t> next(0);
        const auto worker = [&chunks, &next]()
        {
            for(;;)
            {
                const size_t index = next.fetch_add(1, std::memory_order_relaxed);
                if(index >= chunks.size())
                    return;
                auto & chunk = chunks[index];
                chunk.array = json_loadb(chunk.text.data(), chunk.text.size(), JSON_DECODE_ANY, nullptr);
                chunk.ok = chunk.array != nullptr;
            }
        };

        if(threads <= 1)
        {
            worker();
            return;
        }

        std::vector<std::thread> pool;
        pool.reserve(threads);
        for(unsigned i = 0; i < threads; i++)
            pool.emplace_back(worker);
        for(auto & thread : pool)
            thread.join();
    }

    inline std::string keyOf(const char* data, const Member & member)
    {
        return std::string(data + member.keyBegin + 1, member.keyEnd - member.keyBegin - 2);
    }

    inline void releaseChunks(std::vector<Chunk> & chunks, size_t from = 0)
    {
        for(size_t i = from; i < chunks.size(); i++)
        {
            if(chunks[i].array)
            {
                json_decref(chunks[i].array);
                chunks[i].array = nullptr;
            }
        }
    }

    /**
    \brief Parses a database document, splitting large top-level arrays over several threads.

    \param data Document bytes.
    \param size Document size.
    \param stats Optional counters (chunks/threads/bytes), used by the DB profiler.
    \return A jansson value on success, nullptr when the fast path does not apply and the
    caller should parse the document with json_loadb().
    */
    inline JSON load(const char* data, size_t size, Stats* stats = nullptr)
    {
        std::vector<Member> members;
        if(!scanRootMembers(data, size, members) || members.empty())
            return nullptr;

        std::vector<ArrayPlan> plans;
        std::vector<Chunk> chunks;
        std::vector<Element> elements;
        size_t parallelBytes = 0;

        for(size_t i = 0; i < members.size(); i++)
        {
            const auto & member = members[i];
            if(member.escapedKey)
                return nullptr; // never produced by the database layer, fall back
            const auto span = member.valueEnd - member.valueBegin;
            if(span < MinParallelArrayBytes || data[member.valueBegin] != '[')
                continue;
            if(!scanArrayElements(data, size, member.valueBegin, member.valueEnd, elements) || elements.size() < 2)
                return nullptr;

            ArrayPlan plan;
            plan.memberIndex = i;
            plan.firstChunk = chunks.size();

            size_t groupStart = elements.front().begin;
            size_t groupBytes = 0;
            for(size_t e = 0; e < elements.size(); e++)
            {
                groupBytes += elements[e].end - elements[e].begin;
                const bool last = e + 1 == elements.size();
                if(!last && groupBytes < TargetChunkBytes)
                    continue;

                Chunk chunk;
                chunk.text.reserve(elements[e].end - groupStart + 2);
                chunk.text.push_back('[');
                chunk.text.append(data + groupStart, elements[e].end - groupStart);
                chunk.text.push_back(']');
                chunks.push_back(std::move(chunk));
                parallelBytes += elements[e].end - groupStart;

                if(!last)
                {
                    groupStart = elements[e + 1].begin;
                    groupBytes = 0;
                }
            }

            plan.chunkCount = chunks.size() - plan.firstChunk;
            plans.push_back(plan);
        }

        if(chunks.empty())
            return nullptr;

        const unsigned threads = threadCount(chunks.size(), parallelBytes);
        runChunks(chunks, threads);
        for(const auto & chunk : chunks)
        {
            if(!chunk.ok)
            {
                releaseChunks(chunks);
                return nullptr;
            }
        }

        if(stats)
        {
            stats->chunks = chunks.size();
            stats->threads = threads;
            stats->parallelBytes = parallelBytes;
            stats->serialBytes = size - parallelBytes;
        }

        // All fragments parsed: rebuild the root object.
        JSON root = json_object();
        size_t nextPlan = 0;
        for(size_t i = 0; i < members.size(); i++)
        {
            const auto & member = members[i];
            if(nextPlan < plans.size() && plans[nextPlan].memberIndex == i)
            {
                const auto & plan = plans[nextPlan++];
                JSON array = json_array();
                bool extended = true;
                for(size_t c = 0; c < plan.chunkCount; c++)
                {
                    JSON fragment = chunks[plan.firstChunk + c].array;
                    chunks[plan.firstChunk + c].array = nullptr;
                    extended = json_array_extend(array, fragment) == 0;
                    json_decref(fragment);
                    if(!extended)
                        break;
                }
                if(!extended)
                {
                    // json_array_extend() failed; abort the fast path entirely.
                    json_decref(array);
                    json_decref(root);
                    releaseChunks(chunks);
                    return nullptr;
                }
                json_object_set_new(root, keyOf(data, member).c_str(), array);
                continue;
            }

            JSON value = json_loadb(data + member.valueBegin, member.valueEnd - member.valueBegin,
                                    JSON_DECODE_ANY, nullptr);
            if(!value)
            {
                json_decref(root);
                releaseChunks(chunks);
                return nullptr;
            }
            json_object_set_new(root, keyOf(data, member).c_str(), value);
        }

        return root;
    }

    // Streaming loader for the largest tables.
    //
    // The whole-document path above still materializes every table as a jansson
    // tree. For a database with millions of xrefs that tree needs gigabytes and
    // takes seconds to build *and* seconds to free, which dominates both save and
    // load. This class instead parses everything except the named tables; those
    // stay in the buffer and are handed out in chunks, so the caller can
    // deserialize them batch by batch while only a few chunks exist at a time.
    class Document
    {
    public:
        /**
        \brief Parses the document, leaving the tables listed in deferredKeys unparsed.

        \return The root object (without the deferred tables), or nullptr when the
        document does not have the expected shape - the caller then falls back to
        the regular whole-document load.
        */
        JSON parse(const char* data, size_t size, const char* const* deferredKeys, size_t deferredCount)
        {
            mData = data;
            mSize = size;
            mDeferred.clear();

            std::vector<Member> members;
            if(!scanRootMembers(data, size, members, deferredKeys, deferredCount) || members.empty())
                return nullptr;

            JSON root = json_object();
            if(!root)
                return nullptr;

            for(size_t memberIndex = 0; memberIndex < members.size(); memberIndex++)
            {
                auto & member = members[memberIndex];
                if(member.escapedKey || data[member.valueBegin] == '\0')
                {
                    json_decref(root);
                    return nullptr;
                }

                const std::string key = keyOf(data, member);
                bool deferred = false;
                for(size_t i = 0; i < deferredCount; i++)
                {
                    if(key == deferredKeys[i])
                    {
                        deferred = true;
                        break;
                    }
                }

                if(deferred)
                {
                    if(data[member.valueBegin] != '[')
                    {
                        json_decref(root);
                        return nullptr;
                    }
                    Span span;
                    span.valueBegin = member.valueBegin;
                    span.valueEnd = member.valueEnd;
                    span.elements = std::move(member.elements);
                    span.hasElements = member.elementsScanned;
                    mDeferred[key] = std::move(span);
                    continue;
                }

                JSON value = json_loadb(data + member.valueBegin, member.valueEnd - member.valueBegin,
                                        JSON_DECODE_ANY, nullptr);
                if(!value)
                {
                    json_decref(root);
                    return nullptr;
                }
                json_object_set_new(root, key.c_str(), value);
            }

            return root;
        }

        bool deferred(const char* key) const
        {
            return mDeferred.find(key) != mDeferred.end();
        }

        /**
        \brief Splits a deferred table into chunks, parses them in parallel batches and
        invokes onChunk(array) for every parsed chunk, in document order.

        \param key Table name.
        \param onChunk Called with an array of entries; it must not retain the array.
        \param stats Optional counters.
        \param onStart Optional callback invoked once with the total number of entries,
        before the first chunk is consumed (used to reserve hash table buckets).
        \return false when a chunk could not be parsed.
        */
        template<class TFn>
        bool forEachChunk(const char* key, TFn onChunk, Stats* stats = nullptr,
                          const std::function<void (size_t)> & onStart = nullptr)
        {
            auto found = mDeferred.find(key);
            if(found == mDeferred.end())
                return true;

            std::vector<Element> scannedElements;
            const std::vector<Element>* elementsPtr = &found->second.elements;
            if(!found->second.hasElements)
            {
                if(!scanArrayElements(mData, mSize, found->second.valueBegin, found->second.valueEnd, scannedElements))
                    return false;
                elementsPtr = &scannedElements;
            }
            const std::vector<Element> & elements = *elementsPtr;
            if(elements.empty())
                return true;
            if(onStart)
                onStart(elements.size());

            // Chunk texts, split at element boundaries.
            std::vector<Chunk> chunks;
            size_t parallelBytes = 0;
            size_t groupStart = elements.front().begin;
            size_t groupBytes = 0;
            for(size_t e = 0; e < elements.size(); e++)
            {
                groupBytes += elements[e].end - elements[e].begin;
                const bool last = e + 1 == elements.size();
                if(!last && groupBytes < StreamingChunkBytes)
                    continue;

                Chunk chunk;
                chunk.text.reserve(elements[e].end - groupStart + 2);
                chunk.text.push_back('[');
                chunk.text.append(mData + groupStart, elements[e].end - groupStart);
                chunk.text.push_back(']');
                parallelBytes += elements[e].end - groupStart;
                chunks.push_back(std::move(chunk));

                if(!last)
                {
                    groupStart = elements[e + 1].begin;
                    groupBytes = 0;
                }
            }

            const unsigned threads = threadCount(chunks.size(), parallelBytes);

            // Pipeline: the workers parse ahead while the caller consumes the chunks
            // in document order. Memory stays bounded by the read-ahead window, and
            // parsing overlaps with deserialization instead of stalling behind it.
            struct Slot
            {
                std::string text;
                JSON array = nullptr;
                std::atomic<bool> ready { false };
            };
            std::vector<Slot> slots(chunks.size());
            for(size_t i = 0; i < chunks.size(); i++)
                slots[i].text = std::move(chunks[i].text);
            chunks.clear();

            const size_t readAhead = std::max<size_t>(2, size_t(threads));
            std::atomic<size_t> parseNext(0);
            std::atomic<size_t> consumed(0);
            std::atomic<bool> aborted(false);

            const auto worker = [&]()
            {
                for(;;)
                {
                    const size_t index = parseNext.fetch_add(1, std::memory_order_relaxed);
                    if(index >= slots.size() || aborted.load(std::memory_order_relaxed))
                        return;
                    // Back-pressure: do not run further ahead than the window.
                    while(!aborted.load(std::memory_order_relaxed) && index >= consumed.load(std::memory_order_relaxed) + readAhead)
                        std::this_thread::yield();

                    auto & slot = slots[index];
                    slot.array = json_loadb(slot.text.data(), slot.text.size(), JSON_DECODE_ANY, nullptr);
                    slot.text.clear();
                    slot.text.shrink_to_fit();
                    slot.ready.store(true, std::memory_order_release);
                }
            };

            std::vector<std::thread> pool;
            pool.reserve(threads > 1 ? threads : 0);
            if(threads <= 1)
            {
                worker();
            }
            else
            {
                for(unsigned i = 0; i < threads; i++)
                    pool.emplace_back(worker);
            }

            bool success = true;
            size_t parsed = 0;
            for(size_t i = 0; i < slots.size(); i++)
            {
                while(!slots[i].ready.load(std::memory_order_acquire))
                    std::this_thread::yield();

                JSON array = slots[i].array;
                slots[i].array = nullptr;
                if(!array)
                {
                    success = false;
                    aborted.store(true, std::memory_order_relaxed);
                }
                else
                {
                    parsed++;
                    success = onChunk(array);
                    json_decref(array);
                    if(!success)
                        aborted.store(true, std::memory_order_relaxed);
                }

                consumed.store(i + 1, std::memory_order_release);
                if(!success)
                    break;
            }

            aborted.store(true, std::memory_order_relaxed);
            // Let the workers notice the abort: they are either parsing a chunk or
            // spinning in the back-pressure loop, both observe the flag.
            consumed.store(slots.size(), std::memory_order_release);
            for(auto & thread : pool)
                thread.join();

            if(stats)
            {
                stats->chunks += parsed;
                stats->threads = threads;
                stats->parallelBytes += parallelBytes;
                stats->serialBytes = mSize - parallelBytes;
            }

            return success;
        }

        /**
        \brief Parses the elements of a deferred table directly (no jansson tree) and
        hands the parsed ranges to the consumer in document order.

        parseRange(data, elements, begin, end) runs on worker threads and returns a
        default-constructible, movable result with a bool `ok` member.
        consumeRange(Result&&) runs on the calling thread.
        \return false when a range failed to parse; ranges consumed before that point
        stay consumed, so the caller must be prepared to re-read the table through
        forEachChunk() (which overwrites the same entries).
        */
        template<class TParse, class TConsume>
        bool forEachParsedRange(const char* key, TParse parseRange, TConsume consumeRange,
                                Stats* stats = nullptr, const std::function<void (size_t)> & onStart = nullptr)
        {
            auto found = mDeferred.find(key);
            if(found == mDeferred.end())
                return true;

            std::vector<Element> scannedElements;
            const std::vector<Element>* elementsPtr = &found->second.elements;
            if(!found->second.hasElements)
            {
                if(!scanArrayElements(mData, mSize, found->second.valueBegin, found->second.valueEnd, scannedElements))
                    return false;
                elementsPtr = &scannedElements;
            }
            const std::vector<Element> & elements = *elementsPtr;
            if(elements.empty())
                return true;
            if(onStart)
                onStart(elements.size());

            struct Range
            {
                size_t begin;
                size_t end;
            };
            std::vector<Range> ranges;
            size_t parallelBytes = 0;
            size_t rangeBegin = 0;
            size_t rangeBytes = 0;
            for(size_t e = 0; e < elements.size(); e++)
            {
                rangeBytes += elements[e].end - elements[e].begin;
                const bool last = e + 1 == elements.size();
                if(!last && rangeBytes < DirectChunkBytes)
                    continue;
                ranges.push_back({ rangeBegin, e + 1 });
                parallelBytes += elements[e].end - elements[rangeBegin].begin;
                rangeBegin = e + 1;
                rangeBytes = 0;
            }

            using Result = typename std::decay<decltype(parseRange(mData, elements, size_t(0), size_t(0)))>::type;
            const unsigned threadsAll = threadCount(ranges.size(), parallelBytes);
            const unsigned workers = unsigned(std::min<size_t>({ size_t(threadsAll), DirectMaxWorkers, ranges.size() }));

            const auto recordStats = [&]()
            {
                if(!stats)
                    return;
                stats->threads = workers;
                stats->parallelBytes += parallelBytes;
                stats->serialBytes = mSize - parallelBytes;
            };

            if(workers <= 1)
            {
                size_t parsed = 0;
                bool success = true;
                for(const auto & range : ranges)
                {
                    Result result = parseRange(mData, elements, range.begin, range.end);
                    if(!result.ok)
                    {
                        success = false;
                        break;
                    }
                    parsed++;
                    success = consumeRange(std::move(result));
                    if(!success)
                        break;
                }
                if(stats)
                    stats->chunks += parsed;
                recordStats();
                return success;
            }

            struct Slot
            {
                Result result;
                std::atomic<bool> ready { false };
            };
            std::vector<Slot> slots(ranges.size());

            std::atomic<size_t> parseNext(0);
            std::atomic<size_t> consumed(0);
            std::atomic<bool> aborted(false);
            const size_t readAhead = workers;

            const auto worker = [&]()
            {
                for(;;)
                {
                    const size_t index = parseNext.fetch_add(1, std::memory_order_relaxed);
                    if(index >= slots.size() || aborted.load(std::memory_order_relaxed))
                        return;
                    while(!aborted.load(std::memory_order_relaxed) && index >= consumed.load(std::memory_order_relaxed) + readAhead)
                        std::this_thread::yield();

                    auto & range = ranges[index];
                    slots[index].result = parseRange(mData, elements, range.begin, range.end);
                    slots[index].ready.store(true, std::memory_order_release);
                }
            };

            std::vector<std::thread> pool;
            pool.reserve(workers);
            for(unsigned i = 0; i < workers; i++)
                pool.emplace_back(worker);

            bool success = true;
            size_t parsed = 0;
            for(size_t i = 0; i < slots.size(); i++)
            {
                while(!slots[i].ready.load(std::memory_order_acquire))
                    std::this_thread::yield();

                Result result = std::move(slots[i].result);
                if(!result.ok)
                {
                    success = false;
                    aborted.store(true, std::memory_order_relaxed);
                }
                else
                {
                    parsed++;
                    success = consumeRange(std::move(result));
                    if(!success)
                        aborted.store(true, std::memory_order_relaxed);
                }

                consumed.store(i + 1, std::memory_order_release);
                if(!success)
                    break;
            }

            aborted.store(true, std::memory_order_relaxed);
            consumed.store(slots.size(), std::memory_order_release);
            for(auto & thread : pool)
                thread.join();

            if(stats)
                stats->chunks += parsed;
            recordStats();
            return success;
        }

    private:
        struct Span
        {
            size_t valueBegin = 0;
            size_t valueEnd = 0;
            std::vector<Element> elements;
            bool hasElements = false;
        };

        const char* mData = nullptr;
        size_t mSize = 0;
        std::unordered_map<std::string, Span> mDeferred;
    };
}
