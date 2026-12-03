#pragma once

#include "analysis.h"

class XrefsAnalysis : public Analysis
{
public:
    XrefsAnalysis(duint base, duint size);

    void Analyse() override;
    void SetMarkers() override;

private:
    struct XREF
    {
        duint addr;
        duint from;
        duint type = 0; // XREFTYPE, resolved while decoding the instruction
    };

    std::vector<XREF> mXrefs;

    duint modbase = 0;
    duint modsize = 0;
    duint modhash = 0;

    bool inModRange(duint addr) const
    {
        return modbase ? (addr >= modbase && addr < modbase + modsize) : inRange(addr);
    }
};