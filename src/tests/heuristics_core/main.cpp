// Standalone unit tests for the DisasmHeuristics x86-64 engine.
//
// The tests use hand-crafted instruction bytes, so they do not depend on a
// debuggee, the database or the GUI. Build target: heuristics_core (see
// src/tests/CMakeLists.txt), output: bin/<arch>/tests/heuristics_core.exe.

#include "disasmheuristics.h"

#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

using namespace DisasmHeuristics;

namespace
{
    int gChecks = 0;
    int gFailures = 0;

    void check(bool condition, const char* test, const char* what)
    {
        gChecks++;
        if(!condition)
        {
            gFailures++;
            std::printf("[heuristics-test] FAIL %s: %s\n", test, what);
        }
    }

    struct Image
    {
        Address base;
        std::vector<uint8_t> data;
        std::vector<Range> ranges;

        Image(Address base, size_t size, bool executable = true)
            : base(base), data(size, 0xCC)
        {
            ranges.emplace_back(base, base + size, executable);
        }

        void put(Address address, std::initializer_list<uint8_t> bytes)
        {
            size_t offset = size_t(address - base);
            for(auto byte : bytes)
            {
                if(offset < data.size())
                    data[offset++] = byte;
            }
        }

        void fill(Address address, size_t count, uint8_t value)
        {
            const size_t offset = size_t(address - base);
            for(size_t i = 0; i < count && offset + i < data.size(); i++)
                data[offset + i] = value;
        }

        void pointer(Address where, Address value)
        {
            const size_t offset = size_t(where - base);
            if(offset + sizeof(value) <= data.size())
                memcpy(data.data() + offset, &value, sizeof(value));
        }
    };

    Result run(Image & image, std::vector<Address> anchors, Options options = Options())
    {
        Engine engine(image.data.data(), image.data.size(), image.base, image.ranges, options);
        return engine.Analyze(anchors);
    }

    const Region* findRegion(const Result & result, RegionKind kind, Address start)
    {
        for(const auto & region : result.regions)
            if(region.kind == kind && region.start == start)
                return &region;
        return nullptr;
    }

    bool hasFinding(const Result & result, FindingType type, Address address)
    {
        for(const auto & finding : result.findings)
            if(finding.type == type && finding.address == address)
                return true;
        return false;
    }

    bool regionCovers(const Result & result, Address address)
    {
        for(const auto & region : result.regions)
            if(address >= region.start && address < region.end)
                return true;
        return false;
    }

    void testReachableAndDeadFunction()
    {
        const char* name = "reachable-and-dead-function";
        Image image(0x1000, 0x40);
        // main: push rbp; mov rbp, rsp; sub rsp, 0x20; mov eax, 1; add rsp, 0x20; pop rbp; ret
        image.put(0x1000, { 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0xB8, 0x01, 0x00, 0x00, 0x00,
                            0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3 });
        image.fill(0x1013, 0x0D, 0xCC);
        // Unreferenced function: push rbp; mov rbp, rsp; mov eax, 0x1337; pop rbp; ret
        image.put(0x1020, { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3,
                            0xCC, 0xCC, 0xCC });

        auto result = run(image, { 0x1000 });
        const Region* dead = findRegion(result, RegionKind::DeadCode, 0x1020);
        check(dead != nullptr, name, "dead function was not detected");
        if(dead)
        {
            check(dead->end == 0x102B, name, "dead function end is wrong");
            check(dead->confidence >= 0.60, name, "dead function confidence is too low");
            check(dead->instructionCount >= 5, name, "dead function instruction count is wrong");
        }
        check(!regionCovers(result, 0x1000), name, "reachable main was classified as dead");
        check(result.stats.reachableInstructions >= 7, name, "reachable main was not fully walked");
    }

    void testJumpOverJunk()
    {
        const char* name = "jump-over-junk";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0xEB, 0x04, 0x31, 0xC0, 0x90, 0x90, 0xC3 });

        auto result = run(image, { 0x1000 });
        const Region* junk = findRegion(result, RegionKind::Junk, 0x1002);
        check(junk != nullptr, name, "junk bytes after jmp were not detected");
        if(junk)
            check(junk->end == 0x1006, name, "junk region end is wrong");
        check(hasFinding(result, FindingType::JumpOverJunk, 0x1000), name, "jump-over-junk finding is missing");
        check(findRegion(result, RegionKind::DeadCode, 0x1002) == nullptr, name, "junk was also reported as dead code");
    }

    void testOpaquePredicate()
    {
        const char* name = "opaque-predicate";
        Image image(0x1000, 0x10);
        // xor eax, eax; jz +2; nop; nop; ret
        image.put(0x1000, { 0x31, 0xC0, 0x74, 0x02, 0x90, 0x90, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::OpaquePredicateTaken, 0x1002), name,
              "always-taken opaque predicate was not detected");
        check(!hasFinding(result, FindingType::OpaquePredicateNotTaken, 0x1002), name,
              "opaque predicate direction is wrong");
    }

    void testCallPopGetPc()
    {
        const char* name = "call-pop-getpc";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::CallPopGetPc, 0x1000), name, "call/pop get-PC idiom was not detected");
    }

    void testPushRet()
    {
        const char* name = "push-ret";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0x68, 0x34, 0x12, 0x00, 0x00, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::PushRet, 0x1000), name, "push/ret idiom was not detected");
    }

    void testOverlappingInstruction()
    {
        const char* name = "overlapping-instruction";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0x55, 0x48, 0x89, 0xE5, 0xC3 });

        auto result = run(image, { 0x1000, 0x1002 });
        check(hasFinding(result, FindingType::OverlappingInstruction, 0x1002), name,
              "branch target inside an instruction was not detected");
        check(findRegion(result, RegionKind::Overlap, 0x1001) != nullptr, name,
              "overlapping instruction region is missing");
    }

    void testDeadStore()
    {
        const char* name = "dead-store";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0xB8, 0x11, 0x11, 0x11, 0x11, 0xB8, 0x22, 0x22, 0x22, 0x22, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::DeadStore, 0x1000), name, "dead store was not detected");
    }

    void testPaddingIsNotCode()
    {
        const char* name = "padding-is-not-code";
        Image image(0x1000, 0x20);
        image.put(0x1000, { 0xC3 });
        image.fill(0x1001, 0x1F, 0x90);

        auto result = run(image, { 0x1000 });
        check(result.regions.empty(), name, "nop padding was classified as dead code");
    }

    void testPointerAnchors()
    {
        const char* name = "pointer-anchors";
        Image image(0x1000, 0x20, true);
        image.ranges.emplace_back(0x2000, 0x2010, false);
        image.data.resize(0x1010);
        // main: ret
        image.put(0x1000, { 0xC3 });
        // unreferenced code at 0x1010
        image.put(0x1010, { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3,
                            0xCC, 0xCC, 0xCC });
        // a data pointer to 0x1010
        image.pointer(0x2000, 0x1010);

        Options withPointers;
        withPointers.scanDataPointers = true;
        auto reachable = run(image, { 0x1000 }, withPointers);
        check(findRegion(reachable, RegionKind::DeadCode, 0x1010) == nullptr, name,
              "code referenced by a data pointer was classified as dead");
        check(reachable.stats.weakAnchors > 0, name, "data pointer anchor was not collected");

        Options withoutPointers;
        withoutPointers.scanDataPointers = false;
        auto dead = run(image, { 0x1000 }, withoutPointers);
        check(findRegion(dead, RegionKind::DeadCode, 0x1010) != nullptr, name,
              "unreferenced code was not detected when pointer anchors are disabled");
    }

    void testOpaquePredicateNotTaken()
    {
        const char* name = "opaque-predicate-not-taken";
        Image image(0x1000, 0x10);
        // mov eax, 1; test eax, eax; jz +0; ret
        image.put(0x1000, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x74, 0x00, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::OpaquePredicateNotTaken, 0x1007), name,
              "never-taken opaque predicate was not detected");
    }

    void testConditionalWriteKeepsValueLive()
    {
        const char* name = "conditional-write-liveness";
        Image image(0x1000, 0x10);
        // mov eax, 1; cmovz eax, ecx; ret
        image.put(0x1000, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x44, 0xC1, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(!hasFinding(result, FindingType::DeadStore, 0x1000), name,
              "conditional move made the previous value look dead");
    }

    void testBlockBoundaryResetsDeadStore()
    {
        const char* name = "dead-store-block-boundary";
        Image image(0x1000, 0x20);
        // mov eax, 1; mov eax, 2; ret; jmp 0x1005 (0x1005 is a branch target)
        image.put(0x1000, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3, 0xEB, 0xF8 });

        auto result = run(image, { 0x1000, 0x100B });
        check(!hasFinding(result, FindingType::DeadStore, 0x1000), name,
              "state leaked across a basic block boundary");
    }

    void testHotpatchJumpIsNotJunk()
    {
        const char* name = "hotpatch-jump";
        Image image(0x1000, 0x10);
        // jmp +2 (over mov edi, edi); ret
        image.put(0x1000, { 0xEB, 0x02, 0x8B, 0xFF, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(!hasFinding(result, FindingType::JumpOverJunk, 0x1000), name,
              "two-byte hotpatch slot was classified as junk");
        check(findRegion(result, RegionKind::Junk, 0x1002) == nullptr, name,
              "two-byte hotpatch slot produced a junk region");
    }

    void testMaximumInstructionLength()
    {
        const char* name = "maximum-instruction-length";
        Image image(0x1000, 0x20);
        // 15-byte nop (14 prefix bytes + 0x90), then ret
        image.put(0x1000, { 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x90, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(result.stats.reachableInstructions == 2, name, "15-byte instruction was not decoded");
        check(result.regions.empty(), name, "15-byte instruction was reported as dead code");
    }
}

int main()
{
    testReachableAndDeadFunction();
    testJumpOverJunk();
    testOpaquePredicate();
    testOpaquePredicateNotTaken();
    testCallPopGetPc();
    testPushRet();
    testOverlappingInstruction();
    testDeadStore();
    testPaddingIsNotCode();
    testPointerAnchors();
    testConditionalWriteKeepsValueLive();
    testBlockBoundaryResetsDeadStore();
    testHotpatchJumpIsNotJunk();
    testMaximumInstructionLength();

    if(gFailures == 0)
        std::printf("[heuristics-test] PASS %d checks\n", gChecks);
    else
        std::printf("[heuristics-test] FAIL %d/%d checks failed\n", gFailures, gChecks);
    return gFailures == 0 ? 0 : 1;
}
