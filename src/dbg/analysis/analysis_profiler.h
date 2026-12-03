#pragma once

// Lightweight profiler for the module analysis passes (src/dbg/analysis).
//
// Enabled at runtime through environment variables, so normal builds keep the
// old behaviour and only pay one branch per instrumented point:
//   X64DBG_ANALYSIS_PROFILE=1          enable profiling
//   X64DBG_ANALYSIS_PROFILE_OUT=<path> log file (default: analysis_profile.log)
//   X64DBG_ANALYSIS_PROFILE_VERBOSE=1  also log every analysed function
//
// A Session produces one text block per analyzer run with:
//   * total time and the time of every named phase,
//   * named counters (instructions, blocks, xrefs, database writes, ...),
//   * meta values (module base/size, function count, ...),
//   * optionally the slowest per-function rows.
//
// The implementation is header-only on purpose: the analysis target is built by
// the generated CMakeLists.txt, and adding a new translation unit there would
// mean touching the cmkr build definition for a diagnostic-only feature.

#include "_global.h"

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace AnalysisProfiler
{
    struct PhaseStat
    {
        const char* name;
        uint64_t ticks;
        uint64_t calls;
    };

    struct ValueStat
    {
        const char* name;
        uint64_t value;
    };

    struct FunctionStat
    {
        duint entry;
        uint64_t ticks;
        uint64_t nodes;
        uint64_t instrs;
    };

    inline uint64_t ticks()
    {
        LARGE_INTEGER counter;
        QueryPerformanceCounter(&counter);
        return uint64_t(counter.QuadPart);
    }

    inline double toMilliseconds(uint64_t value)
    {
        static const double frequency = []
        {
            LARGE_INTEGER f;
            QueryPerformanceFrequency(&f);
            return double(f.QuadPart);
        }();
        return double(value) * 1000.0 / frequency;
    }

    inline const char* environment(const char* name)
    {
        static char buffer[4][1024];
        static int slot = 0;
        char* target = buffer[slot++ & 3];
        size_t required = 0;
        target[0] = '\0';
        if(getenv_s(&required, target, sizeof(buffer[0]), name) != 0)
            target[0] = '\0';
        return target;
    }

    inline bool enabled()
    {
        static const bool value = []
        {
            const char* raw = environment("X64DBG_ANALYSIS_PROFILE");
            return raw[0] != '\0' && strcmp(raw, "0") != 0;
        }();
        return value;
    }

    inline bool verbose()
    {
        static const bool value = []
        {
            const char* raw = environment("X64DBG_ANALYSIS_PROFILE_VERBOSE");
            return raw[0] != '\0' && strcmp(raw, "0") != 0;
        }();
        return value;
    }

    inline const char* logPath()
    {
        static const std::string value = []
        {
            const char* raw = environment("X64DBG_ANALYSIS_PROFILE_OUT");
            if(raw[0] != '\0')
                return std::string(raw);
            return std::string("analysis_profile.log");
        }();
        return value.c_str();
    }

    class Session
    {
    public:
        Session(const char* analyzer, duint base, duint size, const char* module)
            : mAnalyzer(analyzer), mBase(base), mSize(size), mModule(module ? module : ""),
              mStart(ticks()), mEnded(false)
        {
            current() = this;
        }

        ~Session()
        {
            end();
        }

        Session(const Session &) = delete;
        Session & operator=(const Session &) = delete;

        void phaseEnd(const char* name, uint64_t elapsed)
        {
            for(auto & phase : mPhases)
            {
                if(strcmp(phase.name, name) == 0)
                {
                    phase.ticks += elapsed;
                    phase.calls++;
                    return;
                }
            }
            mPhases.push_back({ name, elapsed, 1 });
        }

        void add(const char* name, uint64_t value)
        {
            for(auto & counter : mCounters)
            {
                if(strcmp(counter.name, name) == 0)
                {
                    counter.value += value;
                    return;
                }
            }
            mCounters.push_back({ name, value });
        }

        void meta(const char* name, uint64_t value)
        {
            for(auto & entry : mMeta)
            {
                if(strcmp(entry.name, name) == 0)
                {
                    entry.value = value; // last write wins for meta values
                    return;
                }
            }
            mMeta.push_back({ name, value });
        }

        void function(duint entry, uint64_t elapsed, uint64_t nodes, uint64_t instrs)
        {
            mFunctionCount++;
            mFunctionTicks += elapsed;
            if(!verbose())
                return;
            if(mSlowest.size() >= 10)
            {
                auto worst = std::min_element(mSlowest.begin(), mSlowest.end(),
                                              [](const FunctionStat & a, const FunctionStat & b) { return a.ticks < b.ticks; });
                if(worst == mSlowest.end() || worst->ticks >= elapsed)
                    return;
                mSlowest.erase(worst);
            }
            mSlowest.push_back({ entry, elapsed, nodes, instrs });
        }

        void end()
        {
            if(mEnded)
                return;
            mEnded = true;
            if(current() == this)
                current() = nullptr;
            if(!enabled())
                return;

            FILE* file = nullptr;
            if(fopen_s(&file, logPath(), "ab") != 0 || file == nullptr)
                return;

            const uint64_t total = ticks() - mStart;
            char stamp[64] = "";
            time_t now = time(nullptr);
            tm localTime {};
            if(localtime_s(&localTime, &now) == 0)
                strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &localTime);

            fprintf(file, "=== %s | %s | base=0x%p size=0x%p | total=%.3f ms\n",
                    stamp, mAnalyzer, reinterpret_cast<void*>(mBase), reinterpret_cast<void*>(mSize), toMilliseconds(total));
            if(!mModule.empty())
                fprintf(file, "  module: %s\n", mModule.c_str());

            if(!mPhases.empty())
            {
                fprintf(file, "  phases:\n");
                std::vector<PhaseStat> sorted(mPhases.begin(), mPhases.end());
                std::sort(sorted.begin(), sorted.end(), [](const PhaseStat & a, const PhaseStat & b) { return a.ticks > b.ticks; });
                for(const auto & phase : sorted)
                    fprintf(file, "    %-28s %10.3f ms  calls=%llu\n", phase.name, toMilliseconds(phase.ticks),
                            static_cast<unsigned long long>(phase.calls));
            }

            if(!mCounters.empty())
            {
                fprintf(file, "  counters:\n");
                for(const auto & counter : mCounters)
                    fprintf(file, "    %-28s %llu\n", counter.name, static_cast<unsigned long long>(counter.value));
            }

            if(!mMeta.empty())
            {
                fprintf(file, "  meta:\n");
                for(const auto & entry : mMeta)
                    fprintf(file, "    %-28s %llu\n", entry.name, static_cast<unsigned long long>(entry.value));
            }

            if(mFunctionCount)
            {
                fprintf(file, "  functions: count=%llu avg=%.3f ms\n",
                        static_cast<unsigned long long>(mFunctionCount),
                        toMilliseconds(mFunctionTicks) / double(mFunctionCount));
                for(const auto & fn : mSlowest)
                    fprintf(file, "    fn 0x%p ticks=%.3f ms nodes=%llu instrs=%llu\n", reinterpret_cast<void*>(fn.entry),
                            toMilliseconds(fn.ticks), static_cast<unsigned long long>(fn.nodes),
                            static_cast<unsigned long long>(fn.instrs));
            }
            fprintf(file, "\n");
            fclose(file);
        }

        static Session*& current()
        {
            static Session* session = nullptr;
            return session;
        }

    private:
        const char* mAnalyzer;
        duint mBase;
        duint mSize;
        std::string mModule;
        uint64_t mStart;
        bool mEnded;
        uint64_t mFunctionCount = 0;
        uint64_t mFunctionTicks = 0;
        std::vector<PhaseStat> mPhases;
        std::vector<ValueStat> mCounters;
        std::vector<ValueStat> mMeta;
        std::vector<FunctionStat> mSlowest;
    };

    // RAII phase timer. Always measures, records only while a session is active.
    struct Zone
    {
        const char* const name;
        const uint64_t start;

        explicit Zone(const char* phaseName)
            : name(phaseName), start(ticks())
        {
        }

        ~Zone()
        {
            auto session = Session::current();
            if(session)
                session->phaseEnd(name, ticks() - start);
        }

        Zone(const Zone &) = delete;
        Zone & operator=(const Zone &) = delete;
    };

    inline void add(const char* name, uint64_t value = 1)
    {
        auto session = Session::current();
        if(session)
            session->add(name, value);
    }

    inline void meta(const char* name, uint64_t value)
    {
        auto session = Session::current();
        if(session)
            session->meta(name, value);
    }

    inline void function(duint entry, uint64_t elapsed, uint64_t nodes, uint64_t instrs)
    {
        auto session = Session::current();
        if(session)
            session->function(entry, elapsed, nodes, instrs);
    }
}
