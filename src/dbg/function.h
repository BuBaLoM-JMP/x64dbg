#ifndef _FUNCTION_H
#define _FUNCTION_H

#include "addrinfo.h"

namespace JsonParallel
{
    class Document;
    struct Stats;
}

struct FUNCTIONSINFO : RangeInfo
{
    duint instructioncount;
    duint parent;
};

bool FunctionAdd(duint Start, duint End, bool Manual, duint InstructionCount = 0, duint Parent = 0);
bool FunctionGet(duint Address, duint* Start = nullptr, duint* End = nullptr, duint* InstrCount = nullptr, duint* Parent = nullptr);
bool FunctionOverlaps(duint Start, duint End);
bool FunctionDelete(duint Address);
void FunctionDelRange(duint Start, duint End, bool DeleteManual = false);
class DbJsonWriter;
void FunctionCacheSave(DbJsonWriter & writer);
void FunctionCacheLoad(JSON Root);
void FunctionCacheLoadArray(JSON jsonValues);
bool FunctionCacheLoadDirect(JsonParallel::Document & document, JsonParallel::Stats* stats);
bool FunctionEnum(FUNCTIONSINFO* List, size_t* Size);
void FunctionClear(bool Terminating);
void FunctionGetList(std::vector<FUNCTIONSINFO> & list);
bool FunctionGetInfo(duint Address, FUNCTIONSINFO & info);

#endif // _FUNCTION_H