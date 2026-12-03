#include "xrefsanalysis.h"
#include "analysis_profiler.h"
#include "xrefs.h"
#include "console.h"
#include <module.h>

XrefsAnalysis::XrefsAnalysis(duint base, duint size)
    : Analysis(base, size)
{
    modbase = ModBaseFromAddr(base);
    modsize = ModSizeFromAddr(modbase);
    modhash = ModHashFromAddr(modbase);
}

void XrefsAnalysis::Analyse()
{
    char moduleName[256] = "";
    if(mBase)
        ModNameFromAddr(mBase, moduleName, true);
    AnalysisProfiler::Session session("XrefsAnalysis::Analyse", mBase, mSize, moduleName);

    dputs("Starting xref analysis...");
    auto ticks = GetTickCount();

    uint64_t instructions = 0;
    uint64_t decodeFailures = 0;
    {
        AnalysisProfiler::Zone zone("sweep");
        mXrefs.reserve(mSize / 16);
        for(auto addr = mBase; addr < mBase + mSize;)
        {
            if(!mZydis.Decode(addr, translateAddr(addr)))
            {
                decodeFailures++;
                addr++;
                continue;
            }
            instructions++;
            addr += mZydis.Size();

            XREF xref;
            xref.addr = 0;
            xref.from = (duint)mZydis.Address();
            if(mZydis.IsCall())
                xref.type = XREF_CALL;
            else if(mZydis.IsJump() || mZydis.IsLoop())
                xref.type = XREF_JMP;
            else
                xref.type = XREF_DATA;
            for(auto i = 0; i < mZydis.OpCount(); i++)
            {
                auto dest = (duint)mZydis.ResolveOpValue(i, [](ZydisRegister) -> uint64_t
                {
                    return 0;
                });
                if(inModRange(dest))
                {
                    xref.addr = dest;
                    break;
                }
            }
            if(xref.addr)
                mXrefs.push_back(xref);
        }
    }

    AnalysisProfiler::add("instructions_decoded", instructions);
    AnalysisProfiler::add("decode_failures", decodeFailures);
    AnalysisProfiler::add("xrefs", mXrefs.size());

    dprintf("%u xrefs found in %ums!\n", DWORD(mXrefs.size()), GetTickCount() - ticks);
    session.end();
}

void XrefsAnalysis::SetMarkers()
{
    AnalysisProfiler::Session session("XrefsAnalysis::SetMarkers", mBase, mSize, nullptr);
    {
        AnalysisProfiler::Zone zone("xrefs_del_range");
        XrefDelRange(mBase, mBase + mSize - 1);
    }
    {
        AnalysisProfiler::Zone zone("database");
        // Diagnostic switch (A/B measurements only): insert one reference at a
        // time through the historical XrefAdd entry point.
        static const bool legacyXref = []
        {
            char buffer[8] = "";
            size_t required = 0;
            return getenv_s(&required, buffer, sizeof(buffer), "X64DBG_ANALYSIS_LEGACY_XREF") == 0 && buffer[0] != '\0';
        }();
        if(legacyXref)
        {
            for(size_t i = 0; i < mXrefs.size(); i++)
                XrefAdd(mXrefs[i].addr, mXrefs[i].from);
            AnalysisProfiler::add("xrefs_added", mXrefs.size());
        }
        else
        {
        // Feed the database in large batches: the typed entry point skips the
        // per-reference disassembly, module lookup and locking that XrefAdd
        // performs for a single edge.
        const size_t total = mXrefs.size();
        const size_t batch = 32768;
        std::vector<XREF_EDGE> edges;
        std::vector<XREFTYPE> types;
        edges.reserve(std::min(total, batch));
        types.reserve(std::min(total, batch));
        duint added = 0;
        for(size_t offset = 0; offset < total; offset += batch)
        {
            const size_t count = std::min(batch, total - offset);
            edges.clear();
            types.clear();
            for(size_t i = 0; i < count; i++)
            {
                const auto & xref = mXrefs[offset + i];
                edges.push_back({ xref.addr, xref.from });
                types.push_back(XREFTYPE(xref.type));
            }
            added += XrefAddMultiTyped(modbase, modsize, modhash, edges.data(), types.data(), duint(count));
        }
        AnalysisProfiler::add("xrefs_added", added);
        }
    }
}
