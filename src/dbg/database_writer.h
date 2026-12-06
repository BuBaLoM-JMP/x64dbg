#pragma once

// Streaming writer for the debugger database document.
//
// DbSave used to build the whole database as one jansson object and dump it in a
// second pass. That is fine for a small database, but for a large one (the
// payload can be hundreds of megabytes of JSON, and the tree holds millions of
// objects for a database of ~3 million xrefs) the tree itself becomes the most
// expensive part: building it, dumping it and freeing it costs more than all the
// actual serialization.
//
// This writer instead emits the document incrementally: one member per table, and
// inside a table one serialized entry at a time. Peak memory is then a single
// entry instead of the entire database, and the serialization and the dump are
// fused into one pass.
//
// The produced document is equivalent to what json_dump_callback() produced for
// the same data, except that it is always compact (a few hundred megabytes of
// indented JSON is not human-readable anyway, and the compact form compresses
// better).

#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "filemap.h"
#include "jansson/jansson_x64dbg.h"

// Text helpers for the direct (per-table) writers: formatting an entry by hand
// into a reused buffer is far cheaper than building a jansson object for it.
namespace DbJsonText
{
    inline void appendHex(std::string & out, unsigned long long value)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        char reversed[16];
        int count = 0;
        do
        {
            reversed[count++] = digits[value & 0xF];
            value >>= 4;
        } while(value);
        out.append("0x");
        while(count > 0)
            out.push_back(reversed[--count]);
    }

    inline void appendJsonString(std::string & out, const std::string & text)
    {
        static constexpr char digits[] = "0123456789ABCDEF";
        out.push_back('"');
        for(const char c : text)
        {
            switch(c)
            {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if(static_cast<unsigned char>(c) < 0x20)
                {
                    out.append("\\u00");
                    out.push_back(digits[(c >> 4) & 0xF]);
                    out.push_back(digits[c & 0xF]);
                }
                else
                {
                    out.push_back(c);
                }
                break;
            }
        }
        out.push_back('"');
    }
}

class DbJsonWriter
{
public:
    explicit DbJsonWriter(BufferedWriter & writer)
        : mWriter(writer)
    {
    }

    bool ok() const
    {
        return mOk;
    }

    /** \brief Number of members written into the root object so far. */
    size_t memberCount() const
    {
        return mMembers;
    }

    bool beginObject()
    {
        return raw("{");
    }

    bool endObject()
    {
        return raw("}");
    }

    /** \brief Starts a root member: writes the (escaped) key and a colon. */
    bool beginMember(const char* key)
    {
        if(!mOk)
            return false;
        if(mMembers && !raw(","))
            return false;

        JSON jsonKey = json_string(key);
        if(!jsonKey)
            return false;
        const bool dumped = dump(jsonKey);
        json_decref(jsonKey);
        if(!dumped || !raw(":"))
            return false;

        mMembers++;
        return true;
    }

    /** \brief Writes any jansson value in compact form. */
    bool value(JSON json)
    {
        return mOk && dump(json);
    }

    /** \brief Convenience for a small string value. */
    bool value(const char* text)
    {
        JSON json = json_string(text);
        if(!json)
            return false;
        const bool written = value(json);
        json_decref(json);
        return written;
    }

    bool beginArray()
    {
        return raw("[");
    }

    bool endArray()
    {
        return raw("]");
    }

    /** \brief Separator between two array elements. */
    bool separator()
    {
        return raw(",");
    }

    /** \brief Writes already serialized JSON bytes (used by the direct table writers). */
    bool writeRaw(const char* data, size_t size)
    {
        if(!mOk)
            return false;
        mBytes += size;
        if(!mWriter.Write(data, size))
            mOk = false;
        return mOk;
    }

private:
    bool raw(const char* text)
    {
        if(!mOk)
            return false;
        if(!mWriter.Write(text, strlen(text)))
            mOk = false;
        return mOk;
    }

    bool dump(JSON json)
    {
        if(!mOk)
            return false;
        const auto callback = [](const char* buffer, size_t size, void* data) -> int
        {
            auto self = static_cast<DbJsonWriter*>(data);
            self->mBytes += size;
            return self->mWriter.Write(buffer, size) ? 0 : -1;
        };
        // JSON_ENCODE_ANY is required because a single value (a key string, a
        // note, an entry object) is not a document and jansson refuses to dump
        // scalars without it.
        if(json_dump_callback(json, callback, this, JSON_COMPACT | JSON_ENCODE_ANY) != 0)
        {
            mOk = false;
            return false;
        }
        return true;
    }

public:
    /** \brief Number of payload bytes written (used by the DB profiler). */
    uint64_t bytesWritten() const
    {
        return mBytes;
    }

private:
    BufferedWriter & mWriter;
    size_t mMembers = 0;
    uint64_t mBytes = 0;
    bool mOk = true;
};
