/**
 @file main.cpp

 @brief Standalone tests for the xasm assembler engine.

 The test has two parts:

  1. A directed table of instructions with exact expected bytes. It covers the
     user-visible syntax (tolerance, sizes, branches, prefixes, EVEX/MVEX,
     errors) and protects against regressions.

  2. A generated corpus (corpus_x64.tsv) of instructions produced from a
     structured byte fuzz. Every line is assembled at its recorded address and
     the result is decoded with the x64dbg Zydis wrapper; the formatted text
     must match the original line. The corpus covers over a thousand distinct
     mnemonics.

 Run: xasm_tests [--verbose] [--corpus path]
*/

#include "xasm.h"
#include "zydis_wrapper.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{
    struct DirectedCase
    {
        const char* text;
        const char* bytes;      // expected bytes, empty = do not check
        bool x64;
        unsigned long long address;
        bool expectFailure;
        const char* note;
    };

    const DirectedCase g_cases[] =
    {
        // The example from the task.
        { "mov rax, 23443", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "mov rax, decimal immediate" },
        { "mov rax,23443", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "no space after comma" },
        { "MOV RAX 23443", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "uppercase + missing comma" },
        { "mov  rax ,  23443", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "extra spaces" },
        { "mov rax, 0x5B93", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "hex immediate" },
        { "mov rax, 5B93h", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "MASM hex suffix" },
        { "mov rax, 0b101101110010011", "48 C7 C0 93 5B 00 00", true, 0x140001000, false, "binary immediate" },

        { "mov eax, 1", "B8 01 00 00 00", true, 0x140001000, false, "shortest accumulator form" },
        { "mov eax, 0xFFFFFFFF", "B8 FF FF FF FF", true, 0x140001000, false, "unsigned 32-bit immediate" },
        { "mov rax, 0xFFFFFFFF", "48 B8 FF FF FF FF 00 00 00 00", true, 0x140001000, false, "imm64 preserves value" },
        { "mov rax, 0x1122334455667788", "48 B8 88 77 66 55 44 33 22 11", true, 0x140001000, false, "movabs" },
        { "movabs rax, 1", "48 B8 01 00 00 00 00 00 00 00", true, 0x140001000, false, "explicit movabs form" },
        { "mov rax, -1", "48 C7 C0 FF FF FF FF", true, 0x140001000, false, "negative immediate" },
        { "mov eax, 'A'", "B8 41 00 00 00", true, 0x140001000, false, "char literal" },
        { "mov eax, 1+2*3", "B8 07 00 00 00", true, 0x140001000, false, "expression with precedence" },
        { "mov eax, 10-4/2", "B8 08 00 00 00", true, 0x140001000, false, "division" },
        { "mov eax, 1<<4", "B8 10 00 00 00", true, 0x140001000, false, "shift" },

        { "nop", "90", true, 0x140001000, false, "" },
        { "int3", "CC", true, 0x140001000, false, "" },
        { "int 3", "CC", true, 0x140001000, false, "int3 canonical form" },
        { "syscall", "0F 05", true, 0x140001000, false, "" },
        { "cpuid", "0F A2", true, 0x140001000, false, "" },
        { "ud2", "0F 0B", true, 0x140001000, false, "" },
        { "leave", "C9", true, 0x140001000, false, "" },
        { "push rax", "50", true, 0x140001000, false, "" },
        { "push 1", "6A 01", true, 0x140001000, false, "imm8 push" },
        { "pop rdi", "5F", true, 0x140001000, false, "" },
        { "push qword ptr [rax]", "FF 30", true, 0x140001000, false, "" },
        { "ret", "C3", true, 0x140001000, false, "" },
        { "ret 8", "C2 08 00", true, 0x140001000, false, "" },
        { "ret far", "CB", true, 0x140001000, false, "far return without immediate" },
        { "ret far 0x2400", "CA 00 24", true, 0x140001000, false, "far return with immediate" },
        { "retf 8", "CA 08 00", true, 0x140001000, false, "retf alias" },

        { "mov eax, ebx", "89 D8", true, 0x140001000, false, "" },
        { "mov rax, rbx", "48 89 D8", true, 0x140001000, false, "" },
        { "mov spl, al", "40 88 C4", true, 0x140001000, false, "REX low byte registers" },
        { "mov al, ah", "88 E0", true, 0x140001000, false, "high byte registers" },
        { "xchg eax, eax", "90", true, 0x140001000, false, "nop alias" },
        { "mov [rax], 1", "C7 00 01 00 00 00", true, 0x140001000, false, "implicit dword size" },
        { "mov qword ptr [rax], 1", "48 C7 00 01 00 00 00", true, 0x140001000, false, "" },
        { "mov byte ptr [rax], 1", "C6 00 01", true, 0x140001000, false, "" },
        { "mov [rax], rbx", "48 89 18", true, 0x140001000, false, "size from register" },
        { "mov qword ptr [rax+rbx*4+0x10], rcx", "48 89 4C 98 10", true, 0x140001000, false, "SIB addressing" },
        { "mov eax, dword ptr [rbx+rcx*4+0x10]", "8B 44 8B 10", true, 0x140001000, false, "" },
        { "mov rax, qword ptr [rbp-0x18]", "48 8B 45 E8", true, 0x140001000, false, "disp8" },
        { "mov rax, qword ptr [rsp+8]", "48 8B 44 24 08", true, 0x140001000, false, "" },
        { "mov rax, qword ptr [0x140004000]", "48 8B 05 F9 2F 00 00", true, 0x140001000, false, "absolute -> RIP-relative" },
        { "mov eax, dword ptr [0x401000]", "67 A1 00 10 40 00", true, 0x140001000, false, "32-bit absolute via moffs" },
        { "mov rax, qword ptr fs:[0x30]", "64 67 48 A1 30 00 00 00", true, 0x140001000, false, "fs segment" },
        { "mov rax, qword ptr [rip+0x10]", "48 8B 05 10 00 00 00", true, 0x140001000, false, "explicit RIP displacement" },
        { "lea rax, [rip+0x10]", "48 8D 05 10 00 00 00", true, 0x140001000, false, "" },
        { "lea rcx, [rdx+rax*8+0x100]", "48 8D 8C C2 00 01 00 00", true, 0x140001000, false, "" },
        { "mov eax, dword ptr [eax]", "67 8B 00", true, 0x140001000, false, "address-size override" },

        { "movzx eax, byte ptr [rbx]", "0F B6 03", true, 0x140001000, false, "" },
        { "movzx eax, word ptr [rbx]", "0F B7 03", true, 0x140001000, false, "" },
        { "movsx rax, byte ptr [rbx]", "48 0F BE 03", true, 0x140001000, false, "" },
        { "movsxd rax, eax", "48 63 C0", true, 0x140001000, false, "" },
        { "movd eax, xmm0", "66 0F 7E C0", true, 0x140001000, false, "" },
        { "movq rax, xmm0", "66 48 0F 7E C0", true, 0x140001000, false, "" },
        { "movaps xmm0, xmm1", "0F 28 C1", true, 0x140001000, false, "" },
        { "movups xmm0, xmmword ptr [rax]", "0F 10 00", true, 0x140001000, false, "" },
        { "movdqu xmm0, xmmword ptr [rbx]", "F3 0F 6F 03", true, 0x140001000, false, "" },

        { "add rax, 1", "48 83 C0 01", true, 0x140001000, false, "imm8 sign-extended" },
        { "add rax, rbx", "48 01 D8", true, 0x140001000, false, "" },
        { "add qword ptr [rax], 1", "48 83 00 01", true, 0x140001000, false, "" },
        { "add dword ptr [rax], 0x12345678", "81 00 78 56 34 12", true, 0x140001000, false, "" },
        { "sub eax, 5", "83 E8 05", true, 0x140001000, false, "" },
        { "and eax, 0xF0", "25 F0 00 00 00", true, 0x140001000, false, "accumulator form" },
        { "xor eax, eax", "31 C0", true, 0x140001000, false, "" },
        { "cmp eax, 0", "83 F8 00", true, 0x140001000, false, "" },
        { "test eax, eax", "85 C0", true, 0x140001000, false, "" },
        { "inc rax", "48 FF C0", true, 0x140001000, false, "" },
        { "dec dword ptr [rbx]", "FF 0B", true, 0x140001000, false, "" },
        { "neg rax", "48 F7 D8", true, 0x140001000, false, "" },
        { "not eax", "F7 D0", true, 0x140001000, false, "" },
        { "mul rbx", "48 F7 E3", true, 0x140001000, false, "" },
        { "imul rax", "48 F7 E8", true, 0x140001000, false, "" },
        { "imul rax, rbx", "48 0F AF C3", true, 0x140001000, false, "" },
        { "imul rax, rbx, 5", "48 6B C3 05", true, 0x140001000, false, "" },
        { "shl eax, 1", "D1 E0", true, 0x140001000, false, "" },
        { "shr eax, cl", "D3 E8", true, 0x140001000, false, "" },
        { "sar rax, 3", "48 C1 F8 03", true, 0x140001000, false, "" },
        { "enter 0x10, 0", "C8 10 00 00", true, 0x140001000, false, "" },

        { "jmp 0x140002000", "E9 FB 0F 00 00", true, 0x140001000, false, "near jump" },
        { "jmp short 0x140001010", "EB 0E", true, 0x140001000, false, "short jump" },
        { "je 0x140001010", "74 0E", true, 0x140001000, false, "short jcc" },
        { "jne 0x140003000", "0F 85 FA 1F 00 00", true, 0x140001000, false, "near jcc" },
        { "call 0x140002000", "E8 FB 0F 00 00", true, 0x140001000, false, "" },
        { "call rax", "FF D0", true, 0x140001000, false, "" },
        { "call qword ptr [rax]", "FF 10", true, 0x140001000, false, "" },
        { "loop 0x140001010", "E2 0E", true, 0x140001000, false, "" },
        { "jecxz 0x140001010", "67 E3 0D", true, 0x140001000, false, "" },
        { "xbegin 0x140001010", "C7 F8 0A 00 00 00", true, 0x140001000, false, "manual xbegin encoding" },
        { "sete al", "0F 94 C0", true, 0x140001000, false, "" },
        { "setne byte ptr [rbx]", "0F 95 03", true, 0x140001000, false, "" },
        { "cmove eax, ebx", "0F 44 C3", true, 0x140001000, false, "" },
        { "cmovne rax, rcx", "48 0F 45 C1", true, 0x140001000, false, "" },

        { "rep movsb", "F3 A4", true, 0x140001000, false, "" },
        { "repe cmpsb", "F3 A6", true, 0x140001000, false, "" },
        { "repne scasb", "F2 AE", true, 0x140001000, false, "" },
        { "stosb", "AA", true, 0x140001000, false, "" },
        { "lodsb", "AC", true, 0x140001000, false, "" },

        { "fld qword ptr [rax]", "DD 00", true, 0x140001000, false, "" },
        { "fstp qword ptr [rax]", "DD 18", true, 0x140001000, false, "" },
        { "fadd st0, st1", "D8 C1", true, 0x140001000, false, "" },
        { "fadd qword ptr [rax]", "DC 00", true, 0x140001000, false, "" },
        { "fild dword ptr [rax]", "DB 00", true, 0x140001000, false, "" },
        { "fistp dword ptr [rax]", "DB 18", true, 0x140001000, false, "" },
        { "fnsave [rax]", "DD 30", true, 0x140001000, false, "x87 state operand" },
        { "fxsave [rax]", "0F AE 00", true, 0x140001000, false, "512-byte state operand" },

        { "addps xmm0, xmm1", "0F 58 C1", true, 0x140001000, false, "" },
        { "vaddps ymm0, ymm1, ymm2", "C5 F4 58 C2", true, 0x140001000, false, "VEX" },
        { "vaddpd zmm0, zmm1, zmm2", "62 F1 F5 48 58 C2", true, 0x140001000, false, "EVEX" },
        { "vaddpd zmm0{k1}{z}, zmm1, zmm2", "62 F1 F5 C9 58 C2", true, 0x140001000, false, "mask + zeroing" },
        { "vaddpd zmm0{k1}, zmm1, qword ptr [rax]{1to8}", "62 F1 F5 59 58 00", true, 0x140001000, false, "mask + broadcast" },
        { "vaddpd zmm0, zmm1, zmm2{rn-sae}", "62 F1 F5 18 58 C2", true, 0x140001000, false, "rounding" },
        { "vmovdqu32 zmmword ptr [rax]{k1}, zmm0", "62 F1 7E 49 7F 00", true, 0x140001000, false, "masked store" },
        { "kandw k1, k2, k3", "C5 EC 41 CB", true, 0x140001000, false, "mask registers" },
        { "kmovw k1, eax", "C5 F8 92 C8", true, 0x140001000, false, "" },
        { "vblendvpd ymm13, ymm0, ymmword ptr [r13-0x11], ymm6", "C4 43 7D 4B 6D EF 60", true, 0x140001000, false, "is4 operand" },

        // Modern extensions (Zydis 5): APX, AVX10.2, AMX.
        { "{nf} add r28d, ebp, dword ptr ds:[r25-0x50]", "62 DC 1C 14 03 69 B0", true, 0x140001000, false, "APX REX2 + NDD + {nf}" },
        { "ccmpo {dfv=} byte ptr ds:[rax], al", "62 F4 04 00 38 00", true, 0x140001000, false, "APX EVEX CCMP + DFV" },
        { "ctesto {dfv=cf, of} dword ptr ds:[rax], eax", "62 F4 4C 00 85 00", true, 0x140001000, false, "APX CTEST + typed DFV" },
        { "setzub al", "62 F4 7F 18 42 C0", true, 0x140001000, false, "APX SETZU" },
        { "jmpabs 0x824C0", "D5 00 A1 C0 24 08 00 00 00 00 00", true, 0x140001000, false, "APX JMPABS" },
        { "urdmsr rax, rax", "F2 0F 38 F8 C0", true, 0x140001000, false, "APX MSR access" },
        { "vminmaxps xmm0, xmm22, xmm0, 0x24", "62 F3 4D 00 52 C0 24", true, 0x140001000, false, "AVX10.2 VMINMAXPS" },
        { "vcomxss xmm0, xmm1", "62 F1 7E 08 2F C1", true, 0x140001000, false, "AVX10.2 VCOMXSS" },
        { "vaddbf16 xmm0, xmm22, xmm0", "62 F5 4D 00 58 C0", true, 0x140001000, false, "AVX10 BF16" },
        { "tilemovrow zmm0, tmm0, r22d", "62 F2 4D 40 4A C0", true, 0x140001000, false, "AMX tile row move" },

        { "lock add dword ptr [rax], 1", "F0 83 00 01", true, 0x140001000, false, "" },
        { "lock xadd dword ptr [rax], ecx", "F0 0F C1 08", true, 0x140001000, false, "" },
        { "lock cmpxchg dword ptr [rbx], ecx", "F0 0F B1 0B", true, 0x140001000, false, "" },
        { "xacquire lock add dword ptr [rax], 1", "F0 F2 83 00 01", true, 0x140001000, false, "" },
        { "xrelease lock add dword ptr [rax], 1", "F0 F3 83 00 01", true, 0x140001000, false, "" },
        { "bnd jmp 0x140002000", "F2 E9 FA 0F 00 00", true, 0x140001000, false, "bnd prefix (length-aware)" },
        { "notrack call rax", "3E FF D0", true, 0x140001000, false, "" },

        // 32-bit mode.
        { "push ebp", "55", false, 0x401000, false, "x86" },
        { "mov eax, dword ptr [0x401000]", "A1 00 10 40 00", false, 0x401000, false, "x86 absolute" },
        { "jmp 0x401500", "E9 FB 04 00 00", false, 0x401000, false, "x86 relative" },
        { "jmp 0x33:0x401000", "EA 00 10 40 00 33 00", false, 0x401000, false, "x86 far jump" },
        { "call 0x33:0x401000", "9A 00 10 40 00 33 00", false, 0x401000, false, "x86 far call" },
        { "mov ax, [bx+si]", "66 67 8B 00", false, 0x401000, false, "16-bit addressing" },

        { "imul rax rbx 5", "48 6B C3 05", true, 0x140001000, false, "missing commas, three operands" },
        { "mov rax, qword ptr [(rax*2)*4]", "48 8B 04 C5 00 00 00 00", true, 0x140001000, false, "address scales compose" },
        { "ret far -1", "CA FF FF", false, 0x401000, false, "far return sign-extended imm16" },
        { "mov eax, 1<<64", "B8 00 00 00 00", false, 0x401000, false, "wide shift is zero, not masked" },
        { "mov rax, 0x1_0000", "48 C7 C0 00 00 01 00", true, 0x140001000, false, "underscore digit separator" },

        // Errors that must be reported, not silently encoded.
        { "mov rax, qword ptr [rax-rbx]", "", true, 0x140001000, true, "subtracting a register in an address" },
        { "mov rax, qword ptr [(rax+rbx*2)*4]", "", true, 0x140001000, true, "multiplying a compound address" },
        { "mov rax, 0x1FFFFFFFFFFFFFFFF", "", true, 0x140001000, true, "hex literal overflow" },
        { "mov eax, 99999999999999999999999", "", true, 0x140001000, true, "decimal literal overflow" },
        { "ret far 0x12345", "", false, 0x401000, true, "far return immediate truncation" },
        { "jmp 0x33:0x141000000", "", false, 0x401000, true, "far pointer offset truncation" },
        { "jmp 0x33:0x401000 junk", "", false, 0x401000, true, "trailing text after far pointer" },
        { "mov eax, dword ptr [eax+r8d]", "", false, 0x401000, true, "r8d index in 32-bit mode" },
        { "mvo eax, ebx", "", true, 0x140001000, true, "unknown mnemonic" },
        { "mov al, 0x1234", "", true, 0x140001000, true, "immediate does not fit" },
        { "jmp short 0x140009000", "", true, 0x140001000, true, "short branch out of range" },
        { "vaddpd zmm0{z}, zmm1, zmm2", "", true, 0x140001000, true, "zeroing without mask" },
        { "mov rax, rax, rax", "", true, 0x140001000, true, "too many operands" },
    };

    bool g_verbose = false;
    int g_failures = 0;
    int g_checks = 0;

    std::string BytesToText(const unsigned char* bytes, size_t length)
    {
        std::string text;
        char buffer[8];
        for(size_t i = 0; i < length; i++)
        {
            snprintf(buffer, sizeof(buffer), "%02X", bytes[i]);
            if(!text.empty())
                text += ' ';
            text += buffer;
        }
        return text;
    }

    bool ParseHex(const std::string& text, std::vector<unsigned char>& bytes)
    {
        bytes.clear();
        std::string compact;
        for(char c : text)
            if(!std::isspace((unsigned char)c))
                compact.push_back(c);
        if(compact.empty() || (compact.size() % 2) != 0)
            return false;
        for(size_t i = 0; i < compact.size(); i += 2)
        {
            char pair[3] = { compact[i], compact[i + 1], 0 };
            char* end = nullptr;
            unsigned long value = strtoul(pair, &end, 16);
            if(end != pair + 2 || value > 0xFF)
                return false;
            bytes.push_back((unsigned char)value);
        }
        return true;
    }

    void ReportFailure(const char* kind, const std::string& text, const std::string& expected,
                       const std::string& actual, const std::string& extra)
    {
        g_failures++;
        printf("FAIL [%s] %s\n", kind, text.c_str());
        if(!expected.empty())
            printf("     expected: %s\n", expected.c_str());
        if(!actual.empty())
            printf("     actual:   %s\n", actual.c_str());
        if(!extra.empty())
            printf("     %s\n", extra.c_str());
    }

    void RunMnemonicTable()
    {
        printf("== mnemonic table ==\n");
        int names = 0;
        int missing = 0;
        for(int i = 1; i <= ZYDIS_MNEMONIC_MAX_VALUE; i++)
        {
            const char* name = ZydisMnemonicGetString((ZydisMnemonic)i);
            if(!name || !*name)
                continue;
            names++;
            g_checks++;
            if(!xasm::IsMnemonic(name))
            {
                missing++;
                g_failures++;
                if(missing <= 10)
                    printf("FAIL: mnemonic '%s' is not recognized\n", name);
            }
        }
        printf("mnemonics: %d/%d canonical names recognized\n", names - missing, names);

        static const char* aliases[] =
        {
            "je", "jne", "ja", "jae", "jg", "jge", "jpe", "jpo",
            "sete", "setne", "seta", "cmove", "cmovne", "cmova",
            "loopz", "loopnz", "sal", "retn", "retf", "wait", "movabs"
        };
        for(const char* alias : aliases)
        {
            g_checks++;
            if(!xasm::IsMnemonic(alias))
            {
                g_failures++;
                printf("FAIL: alias '%s' is not recognized\n", alias);
            }
        }
        printf("aliases: %zu checked\n", sizeof(aliases) / sizeof(aliases[0]));
    }

    void RunDirected()
    {
        printf("== directed tests ==\n");
        for(const auto& test : g_cases)
        {
            g_checks++;
            xasm::Options options;
            options.mode = test.x64 ? xasm::Mode::X64 : xasm::Mode::X86;
            options.address = test.address;
            xasm::EncodeResult result;
            char error[512] = {};
            const bool ok = xasm::Assemble(options, test.text, &result, error, sizeof(error));
            if(test.expectFailure)
            {
                if(ok)
                    ReportFailure("should fail", test.text, "", BytesToText(result.bytes, result.length),
                                  test.note);
                else if(g_verbose)
                    printf("ok (rejected): %s  -> %s\n", test.text, error);
                continue;
            }
            if(!ok)
            {
                ReportFailure("assemble", test.text, test.bytes, "", error);
                continue;
            }

            const std::string actual = BytesToText(result.bytes, result.length);
            if(test.bytes[0])
            {
                std::vector<unsigned char> expectedBytes;
                const bool parsed = ParseHex(test.bytes, expectedBytes);
                if(!parsed || expectedBytes.size() != result.length ||
                        memcmp(expectedBytes.data(), result.bytes, result.length) != 0)
                {
                    ReportFailure("bytes", test.text, test.bytes, actual, test.note);
                    continue;
                }
            }

            // Always check that the produced bytes decode back.
            Zydis decoder(test.x64);
            if(!decoder.Disassemble(test.address, result.bytes, result.length) || !decoder.Success())
            {
                ReportFailure("decode", test.text, "", actual, "decoder rejected the output");
                continue;
            }
            if(g_verbose)
                printf("ok: %-50s %-24s -> %s\n", test.text, actual.c_str(),
                       decoder.InstructionText().c_str());
        }
    }

    // Adversarial nesting must be an error, not a stack overflow in the
    // debuggee-facing assembler (the input comes from the command bar).
    void RunRobustness()
    {
        printf("== robustness ==\n");
        auto assemble = [](const std::string& text, bool x64)
        {
            xasm::Options options;
            options.mode = x64 ? xasm::Mode::X64 : xasm::Mode::X86;
            options.address = x64 ? 0x140001000 : 0x401000;
            xasm::EncodeResult result;
            char error[512] = {};
            return xasm::Assemble(options, text.c_str(), &result, error, sizeof(error));
        };
        auto repeated = [](const char* s, int n)
        {
            std::string out;
            for(int i = 0; i < n; i++)
                out += s;
            return out;
        };
        const std::string deepParen = "mov eax, " + repeated("(", 5000) + "1" + repeated(")", 5000);
        const std::string deepUnary = "mov eax, " + repeated("-", 5000) + "1";
        const std::string deepLinear = "mov eax, dword ptr [" + repeated("(", 5000) + "rax" + repeated(")", 5000) + "]";
        const std::string shallowParen = "mov eax, " + repeated("(", 50) + "1" + repeated(")", 50);
        const struct { const std::string* text; bool x64; bool expect; const char* note; } cases[] =
        {
            { &deepParen, true, false, "deep parentheses rejected" },
            { &deepUnary, true, false, "deep unary chain rejected" },
            { &deepLinear, true, false, "deep address parentheses rejected" },
            { &shallowParen, true, true, "reasonable nesting still works" },
        };
        for(const auto& test : cases)
        {
            g_checks++;
            if(assemble(*test.text, test.x64) != test.expect)
            {
                g_failures++;
                printf("FAIL [robustness] %s\n", test.note);
            }
        }
    }

    std::string NormalizeNumbers(const std::string& s)
    {
        std::string out;
        for(size_t i = 0; i < s.size();)
        {
            if(s[i] == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X'))
            {
                out += "0x";
                i += 2;
                const size_t start = i;
                while(i < s.size() && isxdigit((unsigned char)s[i]))
                    i++;
                const std::string digits = s.substr(start, i - start);
                const size_t first = digits.find_first_not_of('0');
                if(first == std::string::npos)
                    out += '0';
                else
                    for(size_t k = first; k < digits.size(); k++)
                        out += (char)tolower((unsigned char)digits[k]);
                continue;
            }
            out += s[i++];
        }
        return out;
    }

    bool TextsEquivalent(const std::string& a, const std::string& b)
    {
        if(NormalizeNumbers(a) == NormalizeNumbers(b))
            return true;
        auto isNop = [](const std::string& s)
        {
            return s == "nop" || s == "xchg eax, eax" || s == "xchg rax, rax" ||
                   s == "xchg ax, ax";
        };
        if(isNop(a) && isNop(b))
            return true;
        if((a == "int3" && b == "int 0x03") || (a == "int 0x03" && b == "int3"))
            return true;
        return false;
    }

    void RunCorpus(const char* path, bool x64)
    {
        printf("== corpus (%s) ==\n", path);
        FILE* file = nullptr;
        if(fopen_s(&file, path, "rb") != 0 || !file)
        {
            printf("FAIL: cannot open corpus\n");
            g_failures++;
            return;
        }
        char line[1024];
        int total = 0;
        int passed = 0;
        int exact = 0;
        int lineNumber = 0;
        while(fgets(line, sizeof(line), file))
        {
            lineNumber++;
            std::string text = line;
            while(!text.empty() && (text.back() == '\n' || text.back() == '\r'))
                text.pop_back();
            if(text.empty() || text[0] == '#')
                continue;
            const size_t tab1 = text.find('\t');
            const size_t tab2 = tab1 == std::string::npos ? std::string::npos : text.find('\t', tab1 + 1);
            if(tab1 == std::string::npos || tab2 == std::string::npos)
                continue;
            const uint64_t address = strtoull(text.substr(0, tab1).c_str(), nullptr, 16);
            const std::string hex = text.substr(tab1 + 1, tab2 - tab1 - 1);
            const std::string expected = text.substr(tab2 + 1);
            std::vector<unsigned char> original;
            if(!ParseHex(hex, original) || original.empty())
                continue;

            total++;
            g_checks++;
            xasm::Options options;
            options.mode = x64 ? xasm::Mode::X64 : xasm::Mode::X86;
            options.address = address;
            xasm::EncodeResult result;
            char error[512] = {};
            if(!xasm::Assemble(options, expected.c_str(), &result, error, sizeof(error)))
            {
                if(g_failures < 40)
                    ReportFailure("corpus", expected, hex, "", std::string("line ") +
                                  std::to_string(lineNumber) + ": " + error);
                else
                    g_failures++;
                continue;
            }
            Zydis decoder(x64);
            if(!decoder.Disassemble(address, result.bytes, result.length) || !decoder.Success())
            {
                ReportFailure("corpus-decode", expected, hex, BytesToText(result.bytes, result.length),
                              "decoder rejected the output");
                continue;
            }
            const std::string actual = decoder.InstructionText();
            if(!TextsEquivalent(actual, expected))
            {
                if(g_failures < 40)
                    ReportFailure("corpus-text", expected, expected, actual,
                                  std::string("line ") + std::to_string(lineNumber));
                else
                    g_failures++;
                continue;
            }
            passed++;
            if(result.length == original.size() &&
                    memcmp(result.bytes, original.data(), original.size()) == 0)
                exact++;
        }
        fclose(file);
        printf("corpus: %d instructions, %d passed, %d byte-identical (%.1f%%)\n",
               total, passed, exact, total ? 100.0 * exact / total : 0.0);
    }
}

int main(int argc, char** argv)
{
    const char* corpus = "corpus_x64.tsv";
    const char* corpusX86 = "corpus_x86.tsv";
    for(int i = 1; i < argc; i++)
    {
        if(!strcmp(argv[i], "--verbose"))
            g_verbose = true;
        else if(!strcmp(argv[i], "--corpus") && i + 1 < argc)
            corpus = argv[++i];
    }

    RunMnemonicTable();
    RunDirected();
    RunRobustness();
    RunCorpus(corpus, true);
    RunCorpus(corpusX86, false);

    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
