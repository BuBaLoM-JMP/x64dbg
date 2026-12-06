#include "function.h"
#include "database_writer.h"
#include "module.h"
#include "memory.h"
#include "threading.h"
#include "database_cb_batcher.h"
#include "jansson/json_parallel.h"

#include <utility>
#include <vector>

struct FunctionSerializer : RangeInfoSerializer<FUNCTIONSINFO>
{
    bool Save(const FUNCTIONSINFO & value) override
    {
        RangeInfoSerializer::Save(value);
        setHex("icount", value.instructioncount);
        setHex("parent", value.parent);
        return true;
    }

    bool Load(FUNCTIONSINFO & value) override
    {
        if(!RangeInfoSerializer::Load(value))
            return false;
        value.parent = 0;
        getHex("parent", value.parent);
        return getHex("icount", value.instructioncount);
    }
};

struct ParsedFunctionRange
{
    bool ok = false;
    std::vector<FUNCTIONSINFO> values;
};

// Direct parser for the canonical function entry shape. Strict like the xref
// parser: any deviation returns ok=false and the caller uses the jansson path.
static ParsedFunctionRange parseFunctionRange(const char* data, const std::vector<JsonParallel::Element> & elements, size_t begin, size_t end)
{
    ParsedFunctionRange result;
    result.values.reserve(end - begin);

    std::vector<std::pair<std::string, duint>> modules;
    modules.reserve(4);
    std::string module;
    module.reserve(64);

    for(size_t index = begin; index < end; index++)
    {
        JsonParallel::DirectCursor cursor{ data, elements[index].end, elements[index].begin };
        FUNCTIONSINFO value {};
        value.manual = true;
        value.parent = 0;
        value.instructioncount = 0;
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

        if(!cursor.consume(',') || !cursor.member("start") || !cursor.parseHex(number))
            return {};
        value.start = duint(number);
        if(!cursor.consume(',') || !cursor.member("end") || !cursor.parseHex(number))
            return {};
        value.end = duint(number);
        if(!cursor.consume(',') || !cursor.member("manual") || !cursor.parseBool(value.manual))
            return {};
        if(!cursor.consume(',') || !cursor.member("icount") || !cursor.parseHex(number))
            return {};
        value.instructioncount = duint(number);
        if(!cursor.consume(',') || !cursor.member("parent") || !cursor.parseHex(number))
            return {};
        value.parent = duint(number);
        if(!cursor.consume('}') || !cursor.finish() || value.end < value.start)
            return {};

        result.values.push_back(std::move(value));
    }

    result.ok = true;
    return result;
}

struct Functions : RangeInfoMap<LockFunctions, FUNCTIONSINFO, FunctionSerializer>
{
    void AdjustValue(FUNCTIONSINFO & value) const override
    {
        auto base = ModBaseFromName(value.mod().c_str());
        RangeInfoMap::AdjustValue(value);
        value.parent += base;
    }

    // Direct streaming writer (same JSON shape as FunctionSerializer emits):
    // {"module":...,"start":...,"end":...,"manual":...,"icount":...,"parent":...}
    void CacheSave(DbJsonWriter & writer) const
    {
        DbProfiler::TableScope profile("functions");
        SHARED_ACQUIRE(LockFunctions);
        const auto & data = GetData();
        if(data.empty())
            return;

        std::unordered_map<duint, std::string> moduleNames;
        moduleNames.reserve(16);

        std::string entry;
        entry.reserve(160);
        bool started = false;
        uint64_t entries = 0;
        for(const auto & itr : data)
        {
            const FUNCTIONSINFO & value = itr.second;
            entry.clear();

            auto moduleFound = moduleNames.find(value.modhash);
            if(moduleFound == moduleNames.end())
                moduleFound = moduleNames.emplace(value.modhash, ModNameFromHash(value.modhash)).first;

            entry.append("{\"module\":");
            DbJsonText::appendJsonString(entry, moduleFound->second);
            entry.append(",\"start\":\"");
            DbJsonText::appendHex(entry, value.start);
            entry.append("\",\"end\":\"");
            DbJsonText::appendHex(entry, value.end);
            entry.append("\",\"manual\":");
            entry.append(value.manual ? "true" : "false");
            entry.append(",\"icount\":\"");
            DbJsonText::appendHex(entry, value.instructioncount);
            entry.append("\",\"parent\":\"");
            DbJsonText::appendHex(entry, value.parent);
            entry.append("\"}");

            if(!started)
            {
                if(!writer.beginMember("functions") || !writer.beginArray())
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
    bool CacheLoadDirect(JsonParallel::Document & document, const char* key, JsonParallel::Stats* stats)
    {
        if(DbCallbackBatcher::IsActive(true))
            return false;
        return document.forEachParsedRange(key, &parseFunctionRange,
                                           [this](ParsedFunctionRange && range)
        {
            CacheLoadValues(std::move(range.values));
            return true;
        }, stats);
    }

protected:
    const char* jsonKey() const override
    {
        return "functions";
    }

    bool populateDbOperation(DbOperation & op, const FUNCTIONSINFO & value) const override
    {
        op.itemType = DbItemTypeFunction;
        op.manual = value.manual;
        op.modhash = value.modhash;
        op.address = value.start;
        op.function.end = value.end;
        op.function.parent = value.parent;
        op.function.icount = value.instructioncount;
        return true;
    }
};

static Functions functions;

bool FunctionAdd(duint Start, duint End, bool Manual, duint InstructionCount, duint Parent)
{
    FUNCTIONSINFO function;
    if(!functions.PrepareValue(function, Start, End, Manual) || FunctionOverlaps(Start, End))
        return false;

    function.instructioncount = InstructionCount;
    function.parent = (Parent ? Parent : Start) - ModBaseFromAddr(Start);

    return functions.Add(function);
}

bool FunctionGet(duint Address, duint* Start, duint* End, duint* InstrCount, duint* Parent)
{
    FUNCTIONSINFO function;
    if(!functions.Get(Functions::VaKey(Address, Address), function))
        return false;
    functions.AdjustValue(function);
    if(Start)
        *Start = function.start;
    if(End)
        *End = function.end;
    if(InstrCount)
        *InstrCount = function.instructioncount;
    if(Parent)
        *Parent = function.parent;
    return true;
}

bool FunctionOverlaps(duint Start, duint End)
{
    // A function can't end before it begins
    if(Start > End)
        return false;
    return functions.Contains(Functions::VaKey(Start, End));
}

bool FunctionDelete(duint Address)
{
    return functions.Delete(Functions::VaKey(Address, Address));
}

void FunctionDelRange(duint Start, duint End, bool DeleteManual)
{
    // Should all functions be deleted?
    // 0x00000000 - 0xFFFFFFFF
    if(Start == 0 && End == ~0)
    {
        FunctionClear(false);
    }
    else
    {
        // The start and end address must be in the same module
        auto moduleBase = ModBaseFromAddr(Start);

        if(moduleBase != ModBaseFromAddr(End))
            return;

        // Convert these to a relative offset
        Start -= moduleBase;
        End -= moduleBase;

        DbCallbackBatcher batcher;

        functions.DeleteWhere([ = ](const FUNCTIONSINFO & value)
        {
            if(!DeleteManual && value.manual)
                return false;
            return value.end >= Start && value.start <= End;
        });
    }
}

void FunctionCacheSave(DbJsonWriter & writer)
{
    functions.CacheSave(writer);
}

void FunctionCacheLoad(JSON Root)
{
    DbCallbackBatcher batcher(true);
    functions.CacheLoad(Root);
    functions.CacheLoad(Root, "auto"); //legacy support
}

void FunctionCacheLoadArray(JSON jsonValues)
{
    functions.CacheLoadArray(jsonValues);
}

bool FunctionCacheLoadDirect(JsonParallel::Document & document, JsonParallel::Stats* stats)
{
    return functions.CacheLoadDirect(document, "autofunctions", stats)
           && functions.CacheLoadDirect(document, "functions", stats);
}

bool FunctionEnum(FUNCTIONSINFO* List, size_t* Size)
{
    return functions.Enum(List, Size);
}

void FunctionClear(bool Terminating)
{
    DbCallbackBatcher batcher;
    functions.Clear(Terminating);
}

void FunctionGetList(std::vector<FUNCTIONSINFO> & list)
{
    functions.GetList(list);
}

bool FunctionGetInfo(duint Address, FUNCTIONSINFO & info)
{
    return functions.Get(Functions::VaKey(Address, Address), info);
}