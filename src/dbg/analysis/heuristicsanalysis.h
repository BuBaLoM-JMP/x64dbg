#pragma once

#include "analysis.h"
#include "disasmheuristics.h"

// Module analysis that applies the DisasmHeuristics engine to the analysed
// image and writes the result into the debugger database (labels/comments).
//
// Anchors are collected from the PE itself (entry point, exports, exception
// directory, TLS callbacks, parent functions) and optionally from the function
// list already present in the database. Data pointers and jump tables are
// followed by the engine as weak evidence.
class HeuristicsAnalysis : public Analysis
{
public:
    HeuristicsAnalysis(duint base, duint size, bool useDatabaseFunctions = false,
                       bool useDataPointers = true, bool applyMarkers = true);
    void Analyse() override;
    void SetMarkers() override;

    const DisasmHeuristics::Result & GetResult() const
    {
        return mResult;
    }

private:
    bool mUseDatabaseFunctions;
    bool mUseDataPointers;
    bool mApplyMarkers;
    DisasmHeuristics::Result mResult;
    std::vector<DisasmHeuristics::Range> mLayout;

    void collectLayout();
    void collectAnchors(std::vector<DisasmHeuristics::Address> & anchors) const;
    void printSummary() const;
};
