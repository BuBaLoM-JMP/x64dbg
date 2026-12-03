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
#include <string>
#include <thread>
#include <vector>

namespace JsonParallel
{
    // Arrays smaller than this are not worth splitting; fragments aim for this size.
    constexpr size_t MinParallelArrayBytes = 4u * 1024u * 1024u;
    constexpr size_t TargetChunkBytes = 2u * 1024u * 1024u;
    constexpr size_t MaxThreads = 8;

    struct Stats
    {
        size_t chunks = 0;
        size_t threads = 0;
        size_t parallelBytes = 0;
        size_t serialBytes = 0;
    };

    struct Member
    {
        size_t keyBegin;   // position of the opening quote
        size_t keyEnd;     // position after the closing quote
        size_t valueBegin;
        size_t valueEnd;
        bool escapedKey;
    };

    struct Element
    {
        size_t begin;
        size_t end;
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
    inline bool scanString(const char* data, size_t size, size_t & pos, bool* escaped = nullptr)
    {
        if(pos >= size || data[pos] != '"')
            return false;
        pos++;
        while(pos < size)
        {
            const char c = data[pos++];
            if(c == '\\')
            {
                if(pos >= size)
                    return false;
                if(escaped)
                    *escaped = true;
                pos++;
            }
            else if(c == '"')
            {
                return true;
            }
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

    // Splits the root object into top-level members.
    inline bool scanRootMembers(const char* data, size_t size, std::vector<Member> & members)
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
            if(!scanValue(data, size, pos))
                return false;
            member.valueEnd = pos;
            members.push_back(member);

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
    inline bool scanArrayElements(const char* data, size_t size, size_t begin, size_t end, std::vector<Element> & elements)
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
                return true;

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
                return true;
            return false;
        }
    }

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

    inline unsigned threadCount(size_t chunkCount)
    {
        auto hardware = std::thread::hardware_concurrency();
        if(hardware == 0)
            hardware = 1;
        const size_t wanted = std::min<size_t>({ size_t(hardware), MaxThreads, chunkCount });
        return unsigned(std::max<size_t>(1, wanted));
    }

    inline void runChunks(std::vector<Chunk> & chunks)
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

        const unsigned threads = threadCount(chunks.size());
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

        runChunks(chunks);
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
            stats->threads = threadCount(chunks.size());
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
}
