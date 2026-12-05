/**
 @file xasm_tables.cpp

 @brief Mnemonic, register, size and prefix tables for xasm.

 The tables are generated at runtime from Zydis (the decoder that x64dbg
 already uses), so the assembler accepts exactly the instruction names the
 disassembler can print. A small alias table maps the friendly Intel names
 (je, setne, cmova, ...) to the canonical Zydis mnemonics.
*/

#include "xasm_internal.h"

#include <algorithm>
#include <cstdio>
#include <unordered_map>

namespace xasm
{
    namespace
    {
        struct Alias
        {
            const char* alias;
            const char* canonical;
        };

        // Intel/NASM spellings of condition codes that the disassembler prints
        // in their canonical Zydis form (jz, setnz, cmovnbe, ...).
        const Alias g_mnemonicAliases[] =
        {
            { "je", "jz" }, { "jne", "jnz" }, { "ja", "jnbe" }, { "jae", "jnb" },
            { "jg", "jnle" }, { "jge", "jnl" }, { "jpe", "jp" }, { "jpo", "jnp" },
            { "jnae", "jb" }, { "jna", "jbe" }, { "jnge", "jl" }, { "jng", "jle" },
            { "jz", "jz" }, { "jnz", "jnz" },
            { "sete", "setz" }, { "setne", "setnz" }, { "seta", "setnbe" },
            { "setae", "setnb" }, { "setg", "setnle" }, { "setge", "setnl" },
            { "setpe", "setp" }, { "setpo", "setnp" }, { "setnae", "setb" },
            { "setna", "setbe" }, { "setnge", "setl" }, { "setng", "setle" },
            { "cmove", "cmovz" }, { "cmovne", "cmovnz" }, { "cmova", "cmovnbe" },
            { "cmovae", "cmovnb" }, { "cmovg", "cmovnle" }, { "cmovge", "cmovnl" },
            { "cmovpe", "cmovp" }, { "cmovpo", "cmovnp" }, { "cmovnae", "cmovb" },
            { "cmovna", "cmovbe" }, { "cmovnge", "cmovl" }, { "cmovng", "cmovle" },
            { "loopz", "loope" }, { "loopnz", "loopne" },
            { "sal", "shl" }, { "retn", "ret" }, { "retq", "ret" },
            { "retf", "ret" }, { "retfq", "ret" },
            { "wait", "fwait" }, { "movabs", "mov" },
            { "subl", "sub" }, { "addl", "add" },
        };

        struct Tables
        {
            std::unordered_map<std::string, ZydisMnemonic> mnemonics;
            std::vector<std::string> mnemonicNames; // canonical + aliases, for hints
            std::unordered_map<std::string, ZydisRegister> registers;
            std::vector<std::string> registerNames;
            std::unordered_map<std::string, int> sizes;
            std::unordered_map<std::string, ZydisInstructionAttributes> prefixes;

            Tables()
            {
                for(int i = 1; i <= ZYDIS_MNEMONIC_MAX_VALUE; i++)
                {
                    auto name = ZydisMnemonicGetString((ZydisMnemonic)i);
                    if(!name || !*name)
                        continue;
                    std::string lower = ToLower(name);
                    mnemonics.emplace(lower, (ZydisMnemonic)i);
                    mnemonicNames.push_back(lower);
                }

                for(const auto & alias : g_mnemonicAliases)
                {
                    auto canonical = mnemonics.find(alias.canonical);
                    if(canonical == mnemonics.end())
                        continue;
                    // Do not shadow a real mnemonic with an alias.
                    if(mnemonics.find(alias.alias) == mnemonics.end())
                        mnemonics.emplace(alias.alias, canonical->second);
                    mnemonicNames.push_back(alias.alias);
                }

                for(int i = 1; i <= ZYDIS_REGISTER_MAX_VALUE; i++)
                {
                    auto name = ZydisRegisterGetString((ZydisRegister)i);
                    if(!name || !*name)
                        continue;
                    std::string lower = ToLower(name);
                    registers.emplace(lower, (ZydisRegister)i);
                    registerNames.push_back(lower);
                }

                // x87 stack registers are printed as st0; accept st(0) too.
                for(int i = 0; i <= 7; i++)
                {
                    char alias[8];
                    snprintf(alias, sizeof(alias), "st(%d)", i);
                    auto reg = registers.find(std::string("st") + char('0' + i));
                    if(reg != registers.end())
                        registers.emplace(alias, reg->second);
                }

                // Common segment/accumulator aliases.
                registers.emplace("flags", ZYDIS_REGISTER_EFLAGS);
                registers.emplace("eflags", ZYDIS_REGISTER_EFLAGS);
                registers.emplace("rflags", ZYDIS_REGISTER_RFLAGS);

                const struct { const char* name; int size; } sizeTable[] =
                {
                    { "byte", 1 }, { "word", 2 }, { "dword", 4 }, { "fword", 6 },
                    { "qword", 8 }, { "tbyte", 10 }, { "tword", 10 }, { "m14", 14 },
                    { "oword", 16 }, { "xmmword", 16 }, { "dqword", 16 },
                    { "ymmword", 32 }, { "yword", 32 },
                    { "zmmword", 64 }, { "zword", 64 },
                    { "mmword", 8 }, { "ptr", 0 },
                };
                for(const auto & s : sizeTable)
                    sizes.emplace(s.name, s.size);

                prefixes.emplace("lock", ZYDIS_ATTRIB_HAS_LOCK);
                prefixes.emplace("rep", ZYDIS_ATTRIB_HAS_REP);
                prefixes.emplace("repe", ZYDIS_ATTRIB_HAS_REPE);
                prefixes.emplace("repz", ZYDIS_ATTRIB_HAS_REPE);
                prefixes.emplace("repne", ZYDIS_ATTRIB_HAS_REPNE);
                prefixes.emplace("repnz", ZYDIS_ATTRIB_HAS_REPNE);
                prefixes.emplace("xacquire", ZYDIS_ATTRIB_HAS_XACQUIRE);
                prefixes.emplace("xrelease", ZYDIS_ATTRIB_HAS_XRELEASE);
                prefixes.emplace("bnd", ZYDIS_ATTRIB_HAS_BND);
                prefixes.emplace("notrack", ZYDIS_ATTRIB_HAS_NOTRACK);
            }
        };

        const Tables & GetTables()
        {
            static const Tables tables;
            return tables;
        }
    }

    ZydisMnemonic FindMnemonic(const std::string & name)
    {
        const auto & tables = GetTables();
        auto it = tables.mnemonics.find(ToLower(name));
        return it == tables.mnemonics.end() ? ZYDIS_MNEMONIC_INVALID : it->second;
    }

    ZydisRegister FindRegister(const std::string & name)
    {
        const auto & tables = GetTables();
        auto it = tables.registers.find(ToLower(name));
        return it == tables.registers.end() ? ZYDIS_REGISTER_NONE : it->second;
    }

    int FindSize(const std::string & name)
    {
        const auto & tables = GetTables();
        auto it = tables.sizes.find(ToLower(name));
        return it == tables.sizes.end() ? -1 : it->second;
    }

    bool FindPrefix(const std::string & name, ZydisInstructionAttributes & attr)
    {
        const auto & tables = GetTables();
        auto it = tables.prefixes.find(ToLower(name));
        if(it == tables.prefixes.end())
            return false;
        attr = it->second;
        return true;
    }

    bool IsRepName(const std::string & name)
    {
        static const char* names[] = { "rep", "repe", "repz", "repne", "repnz" };
        std::string lower = ToLower(name);
        for(const auto n : names)
            if(lower == n)
                return true;
        return false;
    }

    size_t MnemonicCount()
    {
        return GetTables().mnemonicNames.size();
    }

    const char* MnemonicName(size_t index)
    {
        const auto & names = GetTables().mnemonicNames;
        return index < names.size() ? names[index].c_str() : nullptr;
    }

    bool IsMnemonic(const char* text)
    {
        return text && FindMnemonic(text) != ZYDIS_MNEMONIC_INVALID;
    }

    bool EquivalentMnemonic(ZydisMnemonic a, ZydisMnemonic b)
    {
        if(a == b)
            return true;
        // xchg eax, eax is encoded as nop; int 3 is encoded as int3.
        if((a == ZYDIS_MNEMONIC_XCHG && b == ZYDIS_MNEMONIC_NOP) ||
                (a == ZYDIS_MNEMONIC_NOP && b == ZYDIS_MNEMONIC_XCHG))
            return true;
        if((a == ZYDIS_MNEMONIC_INT3 && b == ZYDIS_MNEMONIC_INT) ||
                (a == ZYDIS_MNEMONIC_INT && b == ZYDIS_MNEMONIC_INT3))
            return true;
        return false;
    }

    std::string SuggestMnemonic(const std::string & name)
    {
        std::string lower = ToLower(Trim(name));
        if(lower.empty())
            return {};
        const auto & names = GetTables().mnemonicNames;
        size_t bestDistance = 3;
        const std::string* best = nullptr;
        for(const auto & candidate : names)
        {
            // Cheap length filter before the O(n*m) distance.
            if(candidate.size() + 2 < lower.size() || lower.size() + 2 < candidate.size())
                continue;
            size_t distance = EditDistance(lower, candidate, bestDistance);
            if(distance < bestDistance)
            {
                bestDistance = distance;
                best = &candidate;
            }
        }
        return best ? *best : std::string();
    }

    std::string SuggestRegister(const std::string & name)
    {
        std::string lower = ToLower(Trim(name));
        if(lower.empty())
            return {};
        const auto & names = GetTables().registerNames;
        size_t bestDistance = 3;
        const std::string* best = nullptr;
        for(const auto & candidate : names)
        {
            if(candidate.size() + 1 < lower.size() || lower.size() + 1 < candidate.size())
                continue;
            size_t distance = EditDistance(lower, candidate, bestDistance);
            if(distance < bestDistance)
            {
                bestDistance = distance;
                best = &candidate;
            }
        }
        return best ? *best : std::string();
    }

    std::string SuggestSize(const std::string & name)
    {
        static const char* sizes[] =
        {
            "byte", "word", "dword", "qword", "fword", "tbyte", "tword",
            "oword", "xmmword", "ymmword", "zmmword", "ptr"
        };
        std::string lower = ToLower(Trim(name));
        size_t bestDistance = 3;
        const char* best = nullptr;
        for(const auto candidate : sizes)
        {
            size_t distance = EditDistance(lower, candidate, bestDistance);
            if(distance < bestDistance)
            {
                bestDistance = distance;
                best = candidate;
            }
        }
        return best ? best : std::string();
    }
}
