#include "xrefs.h"
#include "database_writer.h"
#include "addrinfo.h"
#include "analysis/analysis_profiler.h"
#include "database_cb_batcher.h"
#include "jansson/json_parallel.h"

#include <algorithm>
#include <utility>
#include <vector>

struct XREFSINFO : AddrInfo
{
    XREFTYPE type = XREF_NONE;
    // References sorted by address and unique by address (the first record wins,
    // matching the previous unordered_map::emplace semantics). A vector beats a
    // per-entry hash map by a wide margin once a database has millions of
    // targets: no bucket array and no node allocation per reference.
    std::vector<XREF_RECORD> references;

    void addReference(const XREF_RECORD & record)
    {
        const auto itr = std::lower_bound(references.begin(), references.end(), record.addr,
                                          [](const XREF_RECORD & left, duint addr) { return left.addr < addr; });
        if(itr == references.end() || itr->addr != record.addr)
            references.insert(itr, record);
    }
};

struct XrefSerializer : AddrInfoSerializer<XREFSINFO>
{
    bool Save(const XREFSINFO & value) override
    {
        AddrInfoSerializer::Save(value);
        auto references = json_array();
        for(const auto & record : value.references)
        {
            auto reference = json_object();
            json_object_set_new(reference, "addr", json_hex(record.addr));
            json_object_set_new(reference, "type", json_hex(record.type));
            json_array_append_new(references, reference);
        }
        set("references", references);
        return true;
    }

    bool Load(XREFSINFO & value) override
    {
        if(!AddrInfoSerializer::Load(value))
            return false;
        auto references = get("references");
        if(!references)
            return false;
        value.type = XREF_DATA;
        size_t i;
        JSON reference;
        std::vector<XREF_RECORD> records;
        records.reserve(json_array_size(references));
        json_array_foreach(references, i, reference)
        {
            XREF_RECORD record;
            record.addr = duint(json_hex_value(json_object_get(reference, "addr")));
            record.type = XREFTYPE(json_hex_value(json_object_get(reference, "type")));
            value.type = std::max(record.type, value.type);
            records.push_back(record);
        }
        std::stable_sort(records.begin(), records.end(),
                         [](const XREF_RECORD & a, const XREF_RECORD & b) { return a.addr < b.addr; });
        value.references.reserve(records.size());
        for(const auto & record : records)
        {
            if(value.references.empty() || value.references.back().addr != record.addr)
                value.references.push_back(record);
        }
        return true;
    }
};

struct ParsedXrefRange
{
    bool ok = false;
    std::vector<XREFSINFO> values;
};

// Direct parser for the canonical xref entry shape. It is deliberately strict:
// any deviation returns ok=false and the caller reloads the whole table through
// the jansson chunk path (entries inserted so far are overwritten by that path).
static ParsedXrefRange parseXrefRange(const char* data, const std::vector<JsonParallel::Element> & elements, size_t begin, size_t end)
{
    ParsedXrefRange result;
    result.values.reserve(end - begin);

    // A handful of modules is expected; keep the cache tiny and linear.
    std::vector<std::pair<std::string, duint>> modules;
    modules.reserve(4);
    std::string module;
    module.reserve(64);

    for(size_t index = begin; index < end; index++)
    {
        JsonParallel::DirectCursor cursor{ data, elements[index].end, elements[index].begin };
        XREFSINFO value {};
        value.manual = true;
        value.type = XREF_DATA;
        unsigned long long number = 0;

        if(!cursor.consume('{') || !cursor.member("module") || !cursor.parseString(module))
            return {};
        duint moduleHash = 0;
        bool found = false;
        for(const auto & cached : modules)
        {
            if(cached.first == module)
            {
                moduleHash = cached.second;
                found = true;
                break;
            }
        }
        if(!found)
        {
            moduleHash = ModHashFromName(module.c_str());
            modules.emplace_back(module, moduleHash);
        }
        value.modhash = moduleHash;

        if(!cursor.consume(',') || !cursor.member("address") || !cursor.parseHex(number))
            return {};
        value.addr = duint(number);
        if(!cursor.consume(',') || !cursor.member("manual") || !cursor.parseBool(value.manual))
            return {};
        if(!cursor.consume(',') || !cursor.member("references") || !cursor.consume('['))
            return {};

        std::vector<XREF_RECORD> references;
        if(!cursor.consume(']'))
        {
            for(;;)
            {
                XREF_RECORD record {};
                if(!cursor.consume('{') || !cursor.member("addr") || !cursor.parseHex(number))
                    return {};
                record.addr = duint(number);
                if(!cursor.consume(',') || !cursor.member("type") || !cursor.parseHex(number))
                    return {};
                record.type = XREFTYPE(number);
                if(!cursor.consume('}'))
                    return {};
                references.push_back(record);

                if(cursor.consume(','))
                    continue;
                if(cursor.consume(']'))
                    break;
                return {};
            }
        }

        if(!cursor.consume('}') || !cursor.finish())
            return {};

        std::stable_sort(references.begin(), references.end(),
                         [](const XREF_RECORD & a, const XREF_RECORD & b) { return a.addr < b.addr; });
        value.references.reserve(references.size());
        for(const auto & record : references)
        {
            value.type = std::max(record.type, value.type);
            if(value.references.empty() || value.references.back().addr != record.addr)
                value.references.push_back(record);
        }
        result.values.push_back(std::move(value));
    }

    result.ok = true;
    return result;
}

struct Xrefs : AddrInfoHashMap<LockCrossReferences, XREFSINFO, XrefSerializer>
{
    const char* jsonKey() const override
    {
        return "xrefs";
    }

    // Direct streaming writer: with millions of entries, building a jansson
    // object per entry and per reference (plus dumping it again) costs more than
    // the formatting itself. The JSON produced here is the same shape the
    // serializer emits - {"module":...,"address":...,"manual":...,
    // "references":[{"addr":...,"type":...}, ...]} - written into a reused buffer.
    void CacheSave(DbJsonWriter & writer) const
    {
        DbProfiler::TableScope profile("xrefs");
        SHARED_ACQUIRE(LockCrossReferences);
        const auto & data = GetData();
        if(data.empty())
            return;

        static constexpr char hexDigits[] = "0123456789ABCDEF";
        std::unordered_map<duint, std::string> moduleNames;
        moduleNames.reserve(16);

        std::string entry;
        const auto appendHex = [&entry](duint value)
        {
            char reversed[16];
            int count = 0;
            auto remaining = unsigned long long(value);
            do
            {
                reversed[count++] = hexDigits[remaining & 0xF];
                remaining >>= 4;
            } while(remaining);
            entry.append("0x");
            while(count > 0)
                entry.push_back(reversed[--count]);
        };
        const auto appendEscaped = [&entry](const std::string & text)
        {
            entry.push_back('"');
            for(const char c : text)
            {
                switch(c)
                {
                case '"':
                    entry.append("\\\"");
                    break;
                case '\\':
                    entry.append("\\\\");
                    break;
                case '\b':
                    entry.append("\\b");
                    break;
                case '\f':
                    entry.append("\\f");
                    break;
                case '\n':
                    entry.append("\\n");
                    break;
                case '\r':
                    entry.append("\\r");
                    break;
                case '\t':
                    entry.append("\\t");
                    break;
                default:
                    if(static_cast<unsigned char>(c) < 0x20)
                    {
                        entry.append("\\u00");
                        entry.push_back(hexDigits[(c >> 4) & 0xF]);
                        entry.push_back(hexDigits[c & 0xF]);
                    }
                    else
                    {
                        entry.push_back(c);
                    }
                    break;
                }
            }
            entry.push_back('"');
        };

        bool started = false;
        uint64_t entries = 0;
        for(const auto & itr : data)
        {
            const XREFSINFO & value = itr.second;
            entry.clear();
            const size_t approxBytes = 96 + value.references.size() * 36;
            if(entry.capacity() < approxBytes)
                entry.reserve(approxBytes);

            auto moduleFound = moduleNames.find(value.modhash);
            if(moduleFound == moduleNames.end())
                moduleFound = moduleNames.emplace(value.modhash, ModNameFromHash(value.modhash)).first;

            entry.append("{\"module\":");
            appendEscaped(moduleFound->second);
            entry.append(",\"address\":\"");
            appendHex(value.addr);
            entry.append("\",\"manual\":");
            entry.append(value.manual ? "true" : "false");
            entry.append(",\"references\":[");
            bool firstReference = true;
            for(const auto & reference : value.references)
            {
                if(!firstReference)
                    entry.push_back(',');
                firstReference = false;
                entry.append("{\"addr\":\"");
                appendHex(reference.addr);
                entry.append("\",\"type\":\"");
                appendHex(reference.type);
                entry.append("\"}");
            }
            entry.append("]}");

            if(!started)
            {
                if(!writer.beginMember("xrefs") || !writer.beginArray())
                    break;
                started = true;
            }
            else if(!writer.separator())
            {
                break;
            }
            if(!writer.writeRaw(entry.data(), entry.size()))
                break;
            entries++;
        }

        if(started)
        {
            writer.endArray();
            profile.entries(entries);
        }
    }

    // Returns false when the caller should use the jansson chunk path instead
    // (plugin load notifications active, or a strict-parse failure). Ranges
    // consumed before a failure are overwritten by that fallback path.
    bool CacheLoadDirect(JsonParallel::Document & document, JsonParallel::Stats* stats)
    {
        if(DbCallbackBatcher::IsActive(true))
            return false;
        return document.forEachParsedRange("xrefs", &parseXrefRange,
                                           [this](ParsedXrefRange && range)
        {
            CacheLoadValues(std::move(range.values));
            return true;
        }, stats, [this](size_t count)
        {
            PrepareForLoad(count);
        });
    }

    bool supportsDbOperations() const override // Xrefs don't have database notifications
    {
        return false;
    }

protected:
    bool populateDbOperation(DbOperation & op, const XREFSINFO & value) const override // Xrefs don't have database notifications
    {
        return false;
    }
};

static Xrefs xrefs;

bool XrefAdd(duint Address, duint From)
{
    XREF_EDGE edge = { Address, From };
    return XrefAddMulti(&edge, 1) == 1;
}

duint XrefAddMulti(const XREF_EDGE* Edges, duint Count)
{
    // These types are used in a cache to improve performance
    struct FromInfo
    {
        bool valid = false;
        duint moduleBase = 0;
        duint moduleSize = 0;
        XREF_RECORD xrefRecord{};

        explicit FromInfo(duint from)
        {
            if(!MemIsValidReadPtr(from))
                return;

            {
                SHARED_ACQUIRE(LockModules);

                auto module = ModInfoFromAddr(from);
                if(!module)
                    return;

                moduleBase = module->base;
                moduleSize = module->size;
            }

            BASIC_INSTRUCTION_INFO instInfo;
            DbgDisasmFastAt(from, &instInfo);

            xrefRecord.addr = from - moduleBase;
            if(instInfo.call)
                xrefRecord.type = XREF_CALL;
            else if(instInfo.branch)
                xrefRecord.type = XREF_JMP;
            else
                xrefRecord.type = XREF_DATA;

            valid = true;
        }
    };

    struct AddressInfo
    {
        bool valid = false;
        XREFSINFO* info = nullptr;

        explicit AddressInfo(duint address)
        {
            XREFSINFO preparedInfo;
            if(!xrefs.PrepareValue(preparedInfo, address, false))
                return;

            auto key = Xrefs::VaKey(address);
            auto & mapData = xrefs.GetDataUnsafe();
            auto insertResult = mapData.emplace(key, preparedInfo);

            info = &insertResult.first->second;

            valid = true;
        }
    };

    EXCLUSIVE_ACQUIRE(LockCrossReferences);

    std::unordered_map<duint, FromInfo> fromCache;
    std::unordered_map<duint, AddressInfo> addressCache;
    duint succeeded = 0;
    duint typeCall = 0, typeJmp = 0, typeData = 0;

    for(duint i = 0; i < Count; i++)
    {
        duint address = Edges[i].address;
        duint from = Edges[i].from;

        auto fromCacheIt = fromCache.find(from);
        if(fromCacheIt == fromCache.end())
            fromCacheIt = fromCache.emplace(from, FromInfo(from)).first;

        const auto & fromInfo = fromCacheIt->second;
        if(!fromInfo.valid)
            continue;
        if(address < fromInfo.moduleBase || address >= fromInfo.moduleBase + fromInfo.moduleSize)
            continue;

        auto addressCacheIt = addressCache.find(address);
        if(addressCacheIt == addressCache.end())
            addressCacheIt = addressCache.emplace(address, AddressInfo(address)).first;

        const auto & addressInfo = addressCacheIt->second;
        if(!addressInfo.valid)
            continue;

        auto & info = *addressInfo.info;
        auto & xrefRecord = fromInfo.xrefRecord;
        info.addReference(xrefRecord);
        info.type = std::max(info.type, xrefRecord.type);

        switch(xrefRecord.type)
        {
        case XREF_CALL:
            typeCall++;
            break;
        case XREF_JMP:
            typeJmp++;
            break;
        default:
            typeData++;
            break;
        }

        succeeded++;
    }

    AnalysisProfiler::add("xref_type_call", typeCall);
    AnalysisProfiler::add("xref_type_jmp", typeJmp);
    AnalysisProfiler::add("xref_type_data", typeData);

    return succeeded;
}

duint XrefAddMultiTyped(duint ModuleBase, duint ModuleSize, duint ModuleHash, const XREF_EDGE* Edges, const XREFTYPE* Types, duint Count)
{
    if(!ModuleBase || !ModuleSize || !Edges || !Types)
        return XrefAddMulti(Edges, Count);

    EXCLUSIVE_ACQUIRE(LockCrossReferences);
    auto & mapData = xrefs.GetDataUnsafe();
    duint succeeded = 0;
    duint typeCall = 0, typeJmp = 0, typeData = 0;

    // The module hash and base are known, so the per-reference memory validity
    // check, module lookup and module hash lookup of PrepareValue are skipped.
    mapData.reserve(mapData.size() + size_t(Count / 4) + 16);

    for(duint i = 0; i < Count; i++)
    {
        duint address = Edges[i].address;
        if(address < ModuleBase || address >= ModuleBase + ModuleSize)
            continue;

        XREFSINFO preparedInfo;
        preparedInfo.modhash = ModuleHash;
        preparedInfo.manual = false;
        preparedInfo.addr = address - ModuleBase;

        auto insertResult = mapData.emplace(Xrefs::VaKey(address), preparedInfo);
        auto & info = insertResult.first->second;

        XREF_RECORD record;
        record.addr = Edges[i].from - ModuleBase;
        record.type = Types[i];
        info.addReference(record);
        info.type = std::max(info.type, record.type);

        switch(record.type)
        {
        case XREF_CALL:
            typeCall++;
            break;
        case XREF_JMP:
            typeJmp++;
            break;
        default:
            typeData++;
            break;
        }

        succeeded++;
    }

    AnalysisProfiler::add("xref_type_call", typeCall);
    AnalysisProfiler::add("xref_type_jmp", typeJmp);
    AnalysisProfiler::add("xref_type_data", typeData);

    return succeeded;
}

bool XrefGet(duint Address, XREF_INFO* List)
{
    SHARED_ACQUIRE(LockCrossReferences);
    auto & mapData = xrefs.GetDataUnsafe();
    auto found = mapData.find(Xrefs::VaKey(Address));
    if(found == mapData.end())
        return false;
    if(List->refcount != found->second.references.size())
        return false;
    auto moduleBase = ModBaseFromAddr(Address);
    auto ptr = List->references;
    for(const auto & record : found->second.references)
    {
        *ptr = record;
        ptr->addr += moduleBase;
        ++ptr;
    }
    return true;
}

duint XrefGetCount(duint Address)
{
    SHARED_ACQUIRE(LockCrossReferences);
    auto & mapData = xrefs.GetDataUnsafe();
    auto found = mapData.find(Xrefs::VaKey(Address));
    return found == mapData.end() ? 0 : found->second.references.size();
}

XREFTYPE XrefGetType(duint Address)
{
    SHARED_ACQUIRE(LockCrossReferences);
    auto & mapData = xrefs.GetDataUnsafe();
    auto found = mapData.find(Xrefs::VaKey(Address));
    return found == mapData.end() ? XREF_NONE : found->second.type;
}

bool XrefDeleteAll(duint Address)
{
    return xrefs.Delete(Xrefs::VaKey(Address));
}

void XrefDelRange(duint Start, duint End)
{
    xrefs.DeleteRange(Start, End, false);
}

void XrefCacheSave(DbJsonWriter & writer)
{
    xrefs.CacheSave(writer);
}

void XrefCacheLoadArray(JSON jsonValues)
{
    xrefs.CacheLoadArray(jsonValues);
}

void XrefPrepareForLoad(size_t count)
{
    xrefs.PrepareForLoad(count);
}

bool XrefCacheLoadDirect(JsonParallel::Document & document, JsonParallel::Stats* stats)
{
    return xrefs.CacheLoadDirect(document, stats);
}

void XrefCacheLoad(JSON Root)
{
    DbCallbackBatcher batcher(true);
    xrefs.CacheLoad(Root);
}

void XrefClear(bool Terminating)
{
    xrefs.Clear(Terminating);
}