#ifndef _XREFS_H
#define _XREFS_H

#include "_global.h"
#include "jansson/jansson_x64dbg.h"

namespace JsonParallel
{
    class Document;
    struct Stats;
}

bool XrefAdd(duint Address, duint From);
duint XrefAddMulti(const XREF_EDGE* Edges, duint Count);
// Same as XrefAddMulti, but the caller already knows the module range and the
// xref type (one entry per edge). Used by the analysis passes, which derive the
// type from the instruction they already decoded: this avoids a second
// disassembly plus module/memory lookups for every reference.
duint XrefAddMultiTyped(duint ModuleBase, duint ModuleSize, duint ModuleHash, const XREF_EDGE* Edges, const XREFTYPE* Types, duint Count);
bool XrefGet(duint Address, XREF_INFO* List);
duint XrefGetCount(duint Address);
XREFTYPE XrefGetType(duint Address);
bool XrefDeleteAll(duint Address);
void XrefDelRange(duint Start, duint End);
class DbJsonWriter;
void XrefCacheSave(DbJsonWriter & writer);
void XrefCacheLoadArray(JSON jsonValues);
void XrefPrepareForLoad(size_t count);
bool XrefCacheLoadDirect(JsonParallel::Document & document, JsonParallel::Stats* stats);
void XrefCacheLoad(JSON Root);
void XrefClear(bool Terminating);

#endif // _FUNCTION_H