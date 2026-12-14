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

    void testMovsxdJumpTable()
    {
        const char* name = "movsxd-jump-table";
        Image image(0x1000, 0x100);
        // movsxd rax, dword ptr [rcx*4 + 0x1080]; add rax, 0x1080; jmp rax
        image.put(0x1000, { 0x48, 0x63, 0x04, 0x8D, 0x80, 0x10, 0x00, 0x00,
                            0x48, 0x05, 0x80, 0x10, 0x00, 0x00, 0xFF, 0xE0 });
        // case 1 / case 2 (only reachable through the table)
        image.put(0x1040, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 });
        image.put(0x1060, { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 });
        // table at 0x1080: int32 offsets relative to the table base
        image.put(0x1080, { 0xC0, 0xFF, 0xFF, 0xFF, 0xE0, 0xFF, 0xFF, 0xFF });
        // unreferenced function that must stay dead
        image.put(0x10A0, { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(result.stats.jumpTableTargets >= 2, name, "register switch table was not resolved");
        check(!regionCovers(result, 0x1040), name, "case 1 was classified as dead");
        check(!regionCovers(result, 0x1060), name, "case 2 was classified as dead");
        check(findRegion(result, RegionKind::DeadCode, 0x10A0) != nullptr, name,
              "unreferenced function was hidden by table anchoring");
    }

    void testMovsxdJumpTableBaseRegister()
    {
        const char* name = "movsxd-jump-table-base-reg";
        Image image(0x1000, 0x100);
        // lea rbx, [rip+0x79]          ; rbx = 0x1080 (table)
        // movsxd rax, dword ptr [rbx+rcx*4]
        // add rax, rbx
        // jmp rax
        image.put(0x1000, { 0x48, 0x8D, 0x1D, 0x79, 0x00, 0x00, 0x00,
                            0x48, 0x63, 0x04, 0x8B,
                            0x48, 0x01, 0xD8, 0xFF, 0xE0 });
        image.put(0x1040, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 });
        image.put(0x1060, { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 });
        image.put(0x1080, { 0xC0, 0xFF, 0xFF, 0xFF, 0xE0, 0xFF, 0xFF, 0xFF });

        auto result = run(image, { 0x1000 });
        check(result.stats.jumpTableTargets >= 2, name, "base-register switch table was not resolved");
        check(!regionCovers(result, 0x1040), name, "case 1 was classified as dead");
        check(!regionCovers(result, 0x1060), name, "case 2 was classified as dead");
    }

    void testMovsxdJumpTableModuleBaseRegister()
    {
        const char* name = "movsxd-jump-table-module-base";
        Image image(0x1000, 0x100);
        // mov ecx, dword ptr [rbx+rcx*4+0x80]; add rcx, rbx; jmp rcx
        // (rbx holds the module base; it is never defined in the chain,
        //  mirroring the kernelbase switch idiom found in kernel32)
        image.put(0x1000, { 0x8B, 0x8C, 0x8B, 0x80, 0x00, 0x00, 0x00,
                            0x48, 0x01, 0xD9, 0xFF, 0xE1 });
        image.put(0x1040, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 });
        image.put(0x1060, { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 });
        // table at 0x1080: int32 RVAs relative to the module base (0x1000)
        image.put(0x1080, { 0x40, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00 });
        image.put(0x10A0, { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(result.stats.jumpTableTargets >= 2, name, "module-base register switch table was not resolved");
        check(!regionCovers(result, 0x1040), name, "case 1 was classified as dead");
        check(!regionCovers(result, 0x1060), name, "case 2 was classified as dead");
        check(findRegion(result, RegionKind::DeadCode, 0x10A0) != nullptr, name,
              "unreferenced function was hidden by table anchoring");
    }

    void testUselessInstructions()
    {
        const char* name = "useless-instructions";
        Image image(0x1000, 0x40);
        image.put(0x1000, { 0x48, 0x89, 0xC0 });                   // mov rax, rax
        image.put(0x1003, { 0x48, 0x83, 0xC1, 0x00 });             // add rcx, 0
        image.put(0x1007, { 0x48, 0x8D, 0x12 });                   // lea rdx, [rdx]
        image.put(0x100A, { 0x48, 0xC1, 0xE6, 0x00 });             // shl rsi, 0
        image.put(0x100E, { 0x51, 0x59 });                         // push rcx; pop rcx
        image.put(0x1010, { 0x89, 0xD8 });                         // mov eax, ebx (real work)
        image.put(0x1012, { 0x89, 0xC0 });                         // mov eax, eax (zero-extends: not useless)
        image.put(0x1014, { 0x66, 0x89, 0xC0 });                   // mov ax, ax (identity)
        image.put(0x1017, { 0xC3 });                               // ret

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::UselessInstruction, 0x1000), name, "mov reg,reg not flagged");
        check(hasFinding(result, FindingType::UselessInstruction, 0x1003), name, "add reg,0 not flagged");
        check(hasFinding(result, FindingType::UselessInstruction, 0x1007), name, "lea reg,[reg] not flagged");
        check(hasFinding(result, FindingType::UselessInstruction, 0x100A), name, "shl reg,0 not flagged");
        check(hasFinding(result, FindingType::UselessInstruction, 0x100E), name, "push/pop same register not flagged");
        check(!hasFinding(result, FindingType::UselessInstruction, 0x1010), name, "real mov was flagged");
        check(!hasFinding(result, FindingType::UselessInstruction, 0x1012), name, "32-bit mov reg,reg zero-extension was flagged");
        check(hasFinding(result, FindingType::UselessInstruction, 0x1014), name, "16-bit mov reg,reg not flagged");
    }

    void testJumpToNext()
    {
        const char* name = "jump-to-next";
        Image image(0x1000, 0x10);
        image.put(0x1000, { 0xEB, 0x00 });   // jmp +0
        image.put(0x1002, { 0x74, 0x00 });   // je +0
        image.put(0x1004, { 0xC3 });         // ret

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::JumpToNext, 0x1000), name, "jmp to next instruction not flagged");
        check(hasFinding(result, FindingType::JumpToNext, 0x1002), name, "conditional jump to next not flagged");
    }

    void testOpaquePredicateArithmetic()
    {
        const char* name = "opaque-predicate-arithmetic";
        Image image(0x1000, 0x20);
        // mov eax, 5; add eax, 3; cmp eax, 8; je +0; ret
        image.put(0x1000, { 0xB8, 0x05, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x03, 0x83, 0xF8, 0x08, 0x74, 0x00, 0xC3 });
        // mov eax, 1; test eax, eax; inc eax; jz +0; ret  (inc preserves the proven ZF=0 manifest via result)
        image.put(0x1010, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC0, 0xFF, 0xC0, 0x74, 0x00, 0xC3 });

        auto result = run(image, { 0x1000, 0x1010 });
        check(hasFinding(result, FindingType::OpaquePredicateTaken, 0x100B), name,
              "add/cmp constant folding did not prove the branch");
        check(hasFinding(result, FindingType::OpaquePredicateNotTaken, 0x1019), name,
              "inc did not preserve the proven flags");
    }

    void testPushRetTargetFollowed()
    {
        const char* name = "push-ret-target-followed";
        Image image(0x1000, 0x60);
        // push 0x1020; ret   (control transfer through the stack)
        image.put(0x1000, { 0x68, 0x20, 0x10, 0x00, 0x00, 0xC3 });
        // target block, reachable only through the push/ret idiom
        image.put(0x1020, { 0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3 });

        auto result = run(image, { 0x1000 });
        check(hasFinding(result, FindingType::PushRet, 0x1000), name, "push/ret idiom was not detected");
        check(result.stats.reachableInstructions >= 4, name, "push/ret target block was not walked");
        check(!regionCovers(result, 0x1020), name, "push/ret target was classified as dead");
    }

    void testLeaCodeReferenceAnchors()
    {
        const char* name = "lea-code-reference-anchor";
        Image image(0x1000, 0x60);
        // lea rax, [rip+0x19]  ; rax = 0x1020 (helper address materialized, never called directly)
        // ret
        image.put(0x1000, { 0x48, 0x8D, 0x05, 0x19, 0x00, 0x00, 0x00, 0xC3 });
        // helper reached only through the lea above
        image.put(0x1020, { 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 });

        auto followed = run(image, { 0x1000 });
        check(followed.stats.reachableInstructions >= 4, name,
              "lea-referenced helper was not walked");
        check(!regionCovers(followed, 0x1020), name, "lea-referenced helper was classified as dead");

        Options noFollow;
        noFollow.followCodeRefs = false;
        auto unfollowed = run(image, { 0x1000 }, noFollow);
        check(unfollowed.stats.reachableInstructions < followed.stats.reachableInstructions, name,
              "followCodeRefs=false did not change the walk");
    }

    void testPackedRangeNotScanned()
    {
        const char* name = "packed-range-not-scanned";
        Image image(0x1000, 0x1200);
        image.ranges.clear();
        image.ranges.emplace_back(0x1000, 0x1100, true);
        image.ranges.emplace_back(0x1200, 0x2200, true); // gap keeps ranges unmerged
        // plain code range: ret
        image.put(0x1000, { 0xC3 });
        // packed range: deterministic high-entropy fill, with a textbook
        // dead-function pattern embedded at its start on purpose
        uint32_t state = 0x12345678;
        for(Address a = 0x1200; a < 0x2200; a++)
        {
            state = state * 1664525u + 1013904223u;
            image.data[size_t(a - image.base)] = uint8_t(state >> 24);
        }
        image.put(0x1200, { 0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3 });

        auto result = run(image, { 0x1000 });
        bool anyInPacked = false;
        for(const auto & region : result.regions)
            if(region.start >= 0x1200 && region.start < 0x2200)
                anyInPacked = true;
        check(result.stats.reachableInstructions >= 1, name, "plain code range was not walked");
        check(!anyInPacked, name, "packed range produced dead/junk regions");
        check(!regionCovers(result, 0x1200), name, "embedded pattern inside packed range was classified");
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
    testMovsxdJumpTable();
    testMovsxdJumpTableBaseRegister();
    testMovsxdJumpTableModuleBaseRegister();
    testUselessInstructions();
    testJumpToNext();
    testOpaquePredicateArithmetic();
    testPushRetTargetFollowed();
    testLeaCodeReferenceAnchors();
    testPackedRangeNotScanned();

    if(gFailures == 0)
        std::printf("[heuristics-test] PASS %d checks\n", gChecks);
    else
        std::printf("[heuristics-test] FAIL %d/%d checks failed\n", gFailures, gChecks);
    return gFailures == 0 ? 0 : 1;
}
