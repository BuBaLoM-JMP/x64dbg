#include "cmd-searching.h"
#include "memory.h"
#include "value.h"
#include "variable.h"
#include "reference.h"
#include "assemble.h"
#include "debugger.h"
#include "filehelper.h"
#include "label.h"
#include "stringformat.h"
#include "disasm_helper.h"
#include "symbolinfo.h"

#include <ObjBase.h>
#include <unordered_set>

static int maxFindResults = 5000;

static bool handlePatternArgument(const char* pattern, std::vector<PatternByte> & searchpattern, String* patternshort = nullptr)
{
    searchpattern.clear();
    auto handlePrefix = [&](const char* prefix, size_t size) -> bool
    {
        auto prefixLen = strlen(prefix);
        if(_strnicmp(pattern, prefix, prefixLen) == 0)
        {
            duint value = 0;
            if(!valfromstring(pattern + prefixLen, &value, false))
                return true;
            auto data = (unsigned char*)&value;
            for(size_t i = 0; i < size; i++)
            {
                auto ch = data[i];
                PatternByte b;
                b.data = ch;
                b.mask = 0xFF;
                searchpattern.push_back(b);
            }
            return true;
        }
        return false;
    };
    auto result = (handlePrefix("byte:", 1)
                   || handlePrefix("word:", 2)
                   || handlePrefix("dword:", 4)
#ifdef _WIN64
                   || handlePrefix("qword:", 8)
#endif //_WIN64
                   || handlePrefix("ptr:", ArchValue(4, 8))
                   //remove # from the start and end of the pattern (ODBGScript support)
                   || patterntransform(StringUtils::Trim(stringformatinline(pattern), "#"), searchpattern)) && !searchpattern.empty();
    if(result && patternshort)
    {
        const size_t maxShortSize = 16;
        for(size_t i = 0; i < std::min(searchpattern.size(), maxShortSize); i++)
        {
            auto doNibble = [&patternshort](const PatternByte& n, int shift)
            {
                if((n.mask >> shift) & 0xf)
                    *patternshort += "0123456789ABCDEF"[(n.data >> shift) & 0xf];
                else
                    *patternshort += "?";
            };
            doNibble(searchpattern[i], 4);
            doNibble(searchpattern[i], 0);
        }
        if(searchpattern.size() > maxShortSize)
            *patternshort += "...";
    }
    return result;
}

class SearchTimer
{
public:
    SearchTimer()
    {
        ticks = GetTickCount64();
    }
    void StopTimer()
    {
        ticks = GetTickCount64() - ticks;
    }
    DWORD GetTicks()
    {
        return (DWORD)ticks;
    }
private:
    ULONGLONG ticks;
};

bool cbInstrFind(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 3))
        return false;

    duint addr = 0;
    if(!valfromstring(argv[1], &addr, false))
        return false;

    std::vector<PatternByte> searchpattern;
    if(!handlePatternArgument(argv[2], searchpattern))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to transform pattern!"));
        return false;
    }

    duint size = 0;
    duint base = MemFindBaseAddr(addr, &size, true);
    if(!base)
    {
        dprintf(QT_TRANSLATE_NOOP("DBG", "Invalid memory address %p!\n"), addr);
        return false;
    }
    Memory<unsigned char*> data(size, "cbInstrFind:data");
    if(!MemRead(base, data(), size))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to read memory!"));
        return false;
    }
    duint start = addr - base;
    duint find_size = 0;
    if(argc >= 4)
    {
        if(!valfromstring(argv[3], &find_size))
            find_size = size - start;
        if(find_size > (size - start))
            find_size = size - start;
    }
    else
        find_size = size - start;

    duint foundoffset = patternfind(data() + start, find_size, searchpattern);
    duint result = 0;
    if(foundoffset != -1)
        result = addr + foundoffset;
    varset("$result", result, false);
    return true;
}

bool cbInstrFindAll(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 3))
        return false;

    duint addr = 0;
    if(!valfromstring(argv[1], &addr, false))
        return false;

    std::vector<PatternByte> searchpattern;
    String patternshort;
    if(!handlePatternArgument(argv[2], searchpattern, &patternshort))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to transform pattern!"));
        return false;
    }

    duint size = 0;
    duint base = MemFindBaseAddr(addr, &size, true);
    if(!base)
    {
        dprintf(QT_TRANSLATE_NOOP("DBG", "Invalid memory address %p!\n"), addr);
        return false;
    }
    Memory<unsigned char*> data(size, "cbInstrFindAll:data");
    if(!MemRead(base, data(), size))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to read memory!"));
        return false;
    }
    duint start = addr - base;
    duint find_size = 0;
    bool findData = false;
    if(argc >= 4)
    {
        if(!_stricmp(argv[3], "&data&"))
        {
            find_size = size - start;
            findData = true;
        }
        else if(!valfromstring(argv[3], &find_size))
            find_size = size - start;

        if(find_size > (size - start))
            find_size = size - start;
    }
    else
        find_size = size - start;

    //setup reference view
    String patterntitle = StringUtils::sprintf(GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Pattern: %s")), patternshort.c_str());
    GuiReferenceInitialize(patterntitle.c_str());
    GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
    if(findData)
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Data")));
    else
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
    GuiReferenceSetRowCount(0);
    GuiReferenceReloadData();
    SearchTimer ticks;
    int refCount = 0;
    std::vector<size_t> offsets;
    patternfindAllParallel(data() + start, find_size, searchpattern, offsets, maxFindResults, 0);
    // One row-count update for the whole result set (previously one per row, each queuing a
    // GUI-thread invocation). The &data& column is formatted from the buffer already read
    // above instead of a fresh MemRead per result.
    GuiReferenceSetRowCount((int)offsets.size());
    for(size_t offset : offsets)
    {
        const duint result = addr + offset;
        char msg[GUI_MAX_DISASSEMBLY_SIZE] = "";
        sprintf_s(msg, "%p", (void*)result);
        GuiReferenceSetCellContent(refCount, 0, msg);
        if(findData)
        {
            const unsigned char* bytes = data() + start + offset;
            for(size_t j = 0, k = 0; j < searchpattern.size(); j++)
            {
                if(j)
                    k += sprintf_s(msg + k, sizeof(msg) - k, " ");
                k += sprintf_s(msg + k, sizeof(msg) - k, "%.2X", bytes[j]);
            }
        }
        else
        {
            if(!GuiGetDisassembly(result, msg))
                strcpy_s(msg, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "[Error disassembling]")));
        }
        GuiReferenceSetCellContent(refCount, 1, msg);
        refCount++;
    }
    GuiReferenceReloadData();
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%d occurrences found in %ums\n"), refCount, ticks.GetTicks());
    varset("$result", refCount, false);
    return true;
}

bool cbInstrFindAllMem(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 3))
        return false;

    duint addr = 0;
    if(!valfromstring(argv[1], &addr, false))
        return false;

    std::vector<PatternByte> searchpattern;
    String patternshort;
    if(!handlePatternArgument(argv[2], searchpattern, &patternshort))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Failed to transform pattern!"));
        return false;
    }

    duint find_size = -1;
    bool findData = false;
    REFFINDTYPE moduleFindType = CURRENT_REGION;
    if(argc >= 4)
    {
        if(!_stricmp(argv[3], "&data&"))
            findData = true;
        else if(!valfromstring(argv[3], &find_size))
            findData = false;
    }

    if(argc >= 5)
    {
        if(!_stricmp(argv[4], "user"))
            moduleFindType = USER_MODULES;
        else if(!_stricmp(argv[4], "system"))
            moduleFindType = SYSTEM_MODULES;
        else if(!_stricmp(argv[4], "module"))
            moduleFindType = ALL_MODULES;
    }

    SHARED_ACQUIRE(LockMemoryPages);
    // One shared LockModules acquisition for the whole page scan instead of one per page.
    SharedSectionLocker<LockModules> modulesLock;
    std::vector<SimplePage> searchPages;
    for(auto & itr : memoryPages)
    {
        if(itr.second.mbi.State != MEM_COMMIT)
            continue;

        SimplePage page(duint(itr.second.mbi.BaseAddress), itr.second.mbi.RegionSize);
        if(moduleFindType != CURRENT_REGION)
        {
            auto info = ModInfoFromAddr(page.address);
            if(info)
            {
                if(moduleFindType == ALL_MODULES)
                {
                    // Looking for modules and this region is in a module
                }
                else if(moduleFindType == USER_MODULES && info->party == mod_user)
                {
                    // Looking for user modules and this region is in a user module
                }
                else if(moduleFindType == SYSTEM_MODULES && info->party == mod_system)
                {
                    // Looking for system modules and this region is in a system module
                }
                else
                {
                    // Module type is not matching
                    continue;
                }
            }
            else
            {
                // Region is not a module
                continue;
            }
        }

        if(
            (page.address <= addr && addr < page.address + page.size) ||
            (addr <= page.address && page.address < addr + find_size)
        )
        {
            // One (partially or fully) overlaps the other
            searchPages.push_back(page);
        }
        else if(find_size == -1 && addr <= page.address)
        {
            // Not overlapping, but past the address
            searchPages.push_back(page);
        }
    }
    modulesLock.Unlock();
    SHARED_RELEASE();

    SearchTimer ticks;

    std::vector<duint> results;
    if(!MemFindInMap(searchPages, searchpattern, results, maxFindResults))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "MemFindInMap failed!"));
        return false;
    }

    //setup reference view
    String patterntitle = StringUtils::sprintf(GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Pattern: %s")), patternshort.c_str());
    GuiReferenceInitialize(patterntitle.c_str());
    GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
    if(findData)
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Data")));
    else
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
    GuiReferenceSetRowCount(0);
    GuiReferenceReloadData();

    // Apply the caller's range filter first, then set the row count once for the whole set.
    std::vector<duint> filtered;
    filtered.reserve(results.size());
    for(duint result : results)
    {
        if((result < addr) || ((find_size != -1) && (addr + find_size <= (result + searchpattern.size()))))
        {
            continue;
        }
        filtered.push_back(result);
    }
    GuiReferenceSetRowCount((int)filtered.size());

    int refCount = 0;
    for(duint result : filtered)
    {
        char msg[GUI_MAX_DISASSEMBLY_SIZE] = "";
        sprintf_s(msg, "%p", (void*)result);
        GuiReferenceSetCellContent(refCount, 0, msg);
        if(findData)
        {
            Memory<unsigned char*> printData(searchpattern.size(), "cbInstrFindAll:printData");
            MemRead(result, printData(), printData.size());
            for(size_t j = 0, k = 0; j < printData.size(); j++)
            {
                if(j)
                    k += sprintf_s(msg + k, sizeof(msg) - k, " ");
                k += sprintf_s(msg + k, sizeof(msg) - k, "%.2X", printData()[j]);
            }
        }
        else
        {
            if(!GuiGetDisassembly(result, msg))
                strcpy_s(msg, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "[Error disassembling]")));
        }
        GuiReferenceSetCellContent(refCount, 1, msg);
        refCount++;
    }

    GuiReferenceReloadData();
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%d occurrences found in %ums\n"), refCount, ticks.GetTicks());
    varset("$result", refCount, false);

    return true;
}

// Grow the reference view in blocks of 512 rows instead of one SetRowCount call per result
// (each call queues a GUI-thread invocation and an accessibility notification). RefFind
// trims the row count back to the exact total before the final reload.
static void ensureRefRowCapacity(REFINFO* refinfo)
{
    if(refinfo->refcount >= refinfo->rowCapacity)
    {
        int capacity = refinfo->refcount + 512;
        GuiReferenceSetRowCount(capacity);
        refinfo->rowCapacity = capacity;
    }
}

struct FindAsmInfo
{
    const char* text; // formatted target instruction (from assembling the query)
    ZydisMnemonic mnemonic; // target mnemonic id; compared before any text formatting
    bool hasMnemonic;
    bool mnemonicOnly; // bare-mnemonic query ("jmp"): match on mnemonic id alone, no text
};

static bool cbFindAsm(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    FindAsmInfo* findInfo = (FindAsmInfo*)refinfo->userinfo;
    bool found = false;
    String formatted;
    if(findInfo->mnemonicOnly)
    {
        // Bare-mnemonic query (e.g. "jmp"): every instruction with this mnemonic matches,
        // regardless of operands. No text formatting needed for the check itself.
        found = disasm->GetId() == findInfo->mnemonic;
        if(found)
            formatted = disasm->InstructionText(); // only for the display fallback below
    }
    else if(findInfo->hasMnemonic)
    {
        // Cheap pre-check: only instructions with the same mnemonic can match, and those are
        // rare - the expensive text formatting runs only for them (previously every
        // instruction in the scan range was formatted and case-fold compared).
        if(disasm->GetId() == findInfo->mnemonic)
        {
            formatted = disasm->InstructionText();
            found = !_stricmp(findInfo->text, formatted.c_str());
        }
    }
    else
    {
        found = !_stricmp(findInfo->text, basicinfo->instruction);
    }
    if(found)
    {
        char addrText[20] = "";
        sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
        ensureRefRowCapacity(refinfo);
        GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
        char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
        if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
            GuiReferenceSetCellContent(refinfo->refcount, 1, disassembly);
        else
            GuiReferenceSetCellContent(refinfo->refcount, 1, findInfo->hasMnemonic ? formatted.c_str() : disasm->InstructionText().c_str());
    }
    return found;
}

// Parse a bare-mnemonic findasm query ("jmp", "call", "je", ...): a single token that names
// a Zydis mnemonic. Such queries cannot be assembled (no operands), so findasm treats them
// as "match this mnemonic" searches instead of failing. Returns false for anything else.
static bool parseBareMnemonic(const String & text, ZydisMnemonic & outMnemonic)
{
    // Trim and require exactly one [A-Za-z0-9] token.
    size_t begin = 0;
    size_t end = text.size();
    while(begin < end && isspace((unsigned char)text[begin]))
        begin++;
    while(end > begin && isspace((unsigned char)text[end - 1]))
        end--;
    if(begin == end || end - begin > 32)
        return false;
    String token = text.substr(begin, end - begin);
    for(char ch : token)
        if(!isalnum((unsigned char)ch))
            return false;

    for(unsigned id = 1; id <= ZYDIS_MNEMONIC_MAX_VALUE; id++)
    {
        const char* name = ZydisMnemonicGetString((ZydisMnemonic)id);
        if(name && !_stricmp(name, token.c_str()))
        {
            outMnemonic = (ZydisMnemonic)id;
            return true;
        }
    }

    // Conditional-code aliases, mirroring the formatter hook in zydis_wrapper.cpp (which
    // prints "je" for ZYDIS_MNEMONIC_JZ etc.), so queries match the displayed text.
    static const struct
    {
        const char* alias;
        ZydisMnemonic mnemonic;
    } aliases[] = {
        { "je", ZYDIS_MNEMONIC_JZ },
        { "jne", ZYDIS_MNEMONIC_JNZ },
        { "ja", ZYDIS_MNEMONIC_JNBE },
        { "jae", ZYDIS_MNEMONIC_JNB },
        { "jg", ZYDIS_MNEMONIC_JNLE },
        { "jge", ZYDIS_MNEMONIC_JNL },
        { "cmova", ZYDIS_MNEMONIC_CMOVNBE },
        { "cmovae", ZYDIS_MNEMONIC_CMOVNB },
        { "cmove", ZYDIS_MNEMONIC_CMOVZ },
        { "cmovg", ZYDIS_MNEMONIC_CMOVNLE },
        { "cmovge", ZYDIS_MNEMONIC_CMOVNL },
        { "seta", ZYDIS_MNEMONIC_SETNBE },
        { "setae", ZYDIS_MNEMONIC_SETNB },
        { "sete", ZYDIS_MNEMONIC_SETZ },
        { "setg", ZYDIS_MNEMONIC_SETNLE },
        { "setge", ZYDIS_MNEMONIC_SETNL },
    };
    for(const auto & alias : aliases)
    {
        if(!_stricmp(alias.alias, token.c_str()))
        {
            outMnemonic = alias.mnemonic;
            return true;
        }
    }
    return false;
}

bool cbInstrFindAsm(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 2))
        return false;

    duint addr = 0;
    if(argc < 3 || !valfromstring(argv[2], &addr))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    duint size = 0;
    if(argc >= 4)
        if(!valfromstring(argv[3], &size))
            size = 0;

    duint refFindType = CURRENT_REGION;
    if(argc >= 5 && valfromstring(argv[4], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE && refFindType != USER_MODULES  && refFindType != SYSTEM_MODULES  && refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    unsigned char dest[16];
    int asmsize = 0;
    char error[MAX_ERROR_SIZE] = "";
    auto asmFormat = stringformatinline(argv[1]);

    FindAsmInfo findInfo;
    findInfo.text = nullptr;
    findInfo.mnemonic = ZYDIS_MNEMONIC_INVALID;
    findInfo.hasMnemonic = false;
    findInfo.mnemonicOnly = false;
    String titleText;

    if(assemble(addr + size / 2, dest, &asmsize, asmFormat.c_str(), error))
    {
        BASIC_INSTRUCTION_INFO basicinfo;
        memset(&basicinfo, 0, sizeof(BASIC_INSTRUCTION_INFO));
        disasmfast(dest, addr + size / 2, &basicinfo);

        // Decode the assembled query once to get its mnemonic id for the fast pre-check in
        // cbFindAsm. If that somehow fails, fall back to the historical formatted-text
        // compare (disasmText=true keeps fillbasicinfo formatting every instruction).
        Zydis targetZydis;
        findInfo.text = &basicinfo.instruction[0];
        findInfo.hasMnemonic = targetZydis.Decode(addr + size / 2, dest, asmsize) && targetZydis.Success();
        findInfo.mnemonic = targetZydis.GetId();
        titleText = basicinfo.instruction;

        SearchTimer ticks;
        char title[256] = "";
        sprintf_s(title, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Command: \"%s\"")), titleText.c_str());
        int found = RefFind(addr, size, cbFindAsm, &findInfo, false, title, (REFFINDTYPE)refFindType, !findInfo.hasMnemonic);
        ticks.StopTimer();
        dprintf(QT_TRANSLATE_NOOP("DBG", "%u result(s) in %ums\n"), DWORD(found), ticks.GetTicks());
        varset("$result", found, false);
        return true;
    }

    // The query does not assemble. A bare mnemonic ("jmp", "call", "je", ...) is still a
    // useful search: match every instruction with that mnemonic, whatever its operands.
    ZydisMnemonic bareMnemonic;
    if(!parseBareMnemonic(asmFormat, bareMnemonic))
    {
        dprintf(QT_TRANSLATE_NOOP("DBG", "Failed to assemble \"%s\" (%s)!\n"), asmFormat.c_str(), error);
        return false;
    }
    findInfo.mnemonic = bareMnemonic;
    findInfo.hasMnemonic = true;
    findInfo.mnemonicOnly = true;
    titleText = asmFormat;

    SearchTimer ticks;
    char title[256] = "";
    sprintf_s(title, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Command: \"%s\"")), titleText.c_str());
    int found = RefFind(addr, size, cbFindAsm, &findInfo, false, title, (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u result(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    return true;
}

bool cbInstrRefFind(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 2))
        return false;
    std::string newCommand = std::string("reffindrange ") + argv[1] + std::string(",") + argv[1];
    if(argc > 2)
        newCommand += std::string(",") + argv[2];
    if(argc > 3)
        newCommand += std::string(",") + argv[3];
    if(argc > 4)
        newCommand += std::string(",") + argv[4];
    return cmddirectexec(newCommand.c_str());
}

struct VALUERANGE
{
    duint start;
    duint end;
};

static bool cbRefFind(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(sizeof(duint) * 2, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    bool found = false;
    VALUERANGE* range = (VALUERANGE*)refinfo->userinfo;
    duint start = range->start;
    duint end = range->end;
    if((basicinfo->type & TYPE_VALUE) == TYPE_VALUE)
    {
        duint value = basicinfo->value.value;
        if(value >= start && value <= end)
            found = true;
        // Workaround for sign-extended values, see: https://github.com/x64dbg/x64dbg/issues/2824
        if((value & ArchValue(0x80000000, 0x800000000000)) != 0)
        {
            switch(basicinfo->value.size)
            {
            case size_byte:
                value &= 0xFF;
                break;
            case size_word:
                value &= 0xFFFF;
                break;
            case size_dword:
                value &= 0xFFFFFFFF;
                break;
            default:
                break;
            }
            if(value >= start && value <= end)
                found = true;
        }
    }
    if((basicinfo->type & TYPE_MEMORY) == TYPE_MEMORY)
    {
        duint value = basicinfo->memory.value;
        if(value >= start && value <= end)
            found = true;
    }
    if((basicinfo->type & TYPE_ADDR) == TYPE_ADDR)
    {
        duint value = basicinfo->addr;
        if(value >= start && value <= end)
            found = true;
    }
    if(found)
    {
        char addrText[20] = "";
        sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
        ensureRefRowCapacity(refinfo);
        GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
        char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
        if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
            GuiReferenceSetCellContent(refinfo->refcount, 1, disassembly);
        else
            GuiReferenceSetCellContent(refinfo->refcount, 1, disasm->InstructionText().c_str());
    }
    return found;
}

bool cbInstrRefFindRange(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 2))
        return false;
    VALUERANGE range;
    if(!valfromstring(argv[1], &range.start, false))
        return false;
    if(argc < 3 || !valfromstring(argv[2], &range.end, false))
        range.end = range.start;
    duint addr = 0;
    if(argc < 4 || !valfromstring(argv[3], &addr))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    duint size = 0;
    if(argc >= 5)
        if(!valfromstring(argv[4], &size))
            size = 0;
    SearchTimer ticks;
    char title[256] = "";
    if(range.start == range.end)
        sprintf_s(title, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Constant: %p")), range.start);
    else
        sprintf_s(title, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Range: %p-%p")), range.start, range.end);

    duint refFindType = CURRENT_REGION;
    if(argc >= 6 && valfromstring(argv[5], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE &&  refFindType != USER_MODULES &&  refFindType != SYSTEM_MODULES &&  refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    int found = RefFind(addr, size, cbRefFind, &range, false, title, (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u reference(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    return true;
}

// Cheap pre-filter for cbRefStr candidates. DbgGetStringAt (disasmgetstringatwrapper) costs
// several process reads per call (pointer chase + possible-string probe + full string read,
// times two) - most operand values in a sweep are not strings at all. One 16-byte read
// rejects the vast majority; anything remotely plausible (or any doubt, e.g. a short read at
// a page end) falls through to the wrapper, which remains the sole authority on "is this a
// string". The predicate is a strict superset of the wrapper's accept cases:
//   direct ASCII/DBCS: >= 2 chars, none a C0 control (tab/newline/etc. allowed) or DEL
//   direct UTF-16:     >= 2 wide chars passing the wrapper's wide-char filters
//   indirect:          a pointer-sized value at addr points into readable memory
static bool RefStrCandidate(duint addr)
{
    if(!MemIsValidReadPtrUnsafe(addr, true))
        return false;
    unsigned char buf[16];
    if(!MemReadUnsafe(addr, buf, sizeof(buf)))
        return true; // partial read (e.g. page end): let the wrapper decide

    auto plausibleByte = [](unsigned char c)
    {
        if(c == 0 || c == 0x7F)
            return false;
        if(c < 0x20 && c != '\t' && c != '\n' && c != '\v' && c != '\f' && c != '\r')
            return false;
        return true;
    };
    if(plausibleByte(buf[0]) && plausibleByte(buf[1]))
        return true; // ASCII/DBCS direct string (wrapper re-validates fully)

    unsigned wc0 = buf[0] | (buf[1] << 8);
    unsigned wc1 = buf[2] | (buf[3] << 8);
    bool wc0Plausible = wc0 != 0
                         && (wc0 >= 0x80 || isprint((int)wc0) || isspace((int)wc0))
                         && !(wc0 >= 0x80 && wc0 < 0xA0)
                         && wc0 != 0xFF
                         && wc0 < 0xD800;
    if(wc0Plausible && wc1 != 0)
        return true; // UTF-16 direct string

    duint ptrval = 0;
    memcpy(&ptrval, buf, sizeof(ptrval));
    if(ptrval && MemIsValidReadPtrUnsafe(ptrval, true))
        return true; // indirect string pointer: wrapper validates the target
    return false;
}

// Per-search memoization for cbRefStr: the same string address is typically referenced by
// many instructions, and DbgGetStringAt costs several process-memory reads per call.
struct RefStrCache
{
    std::unordered_map<duint, String> found;
    std::unordered_set<duint> missed;
    static const size_t MaxEntries = 1 << 22;
};

static bool cbRefStr(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(50, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "String Address")));
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "String")));
        GuiReferenceAddCommand(GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Follow in Disassembly and Dump")), "disasm $0;dump $2");
        GuiReferenceAddCommand(GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Follow string in Dump")), "dump $2");
        GuiReferenceSetSearchStartCol(2); //only search the strings
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    bool found = false;
    char string[MAX_STRING_SIZE] = "";
    if(basicinfo->branch) //branches have no strings (jmp dword [401000])
        return false;
    auto addRef = [&](duint strAddr)
    {
        char addrText[20] = "";
        sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
        char strAddrText[20] = "";
        sprintf_s(strAddrText, "%p", (void*)strAddr);
        ensureRefRowCapacity(refinfo);
        GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
        char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
        if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
            GuiReferenceSetCellContent(refinfo->refcount, 1, disassembly);
        else
            GuiReferenceSetCellContent(refinfo->refcount, 1, disasm->InstructionText().c_str());
        GuiReferenceSetCellContent(refinfo->refcount, 2, strAddrText);
        GuiReferenceSetCellContent(refinfo->refcount, 3, string);
        refinfo->refcount++;
    };
    auto getString = [refinfo](duint strAddr, char* out) -> bool
    {
        if(!strAddr)
            return false;
        RefStrCache* cache = (RefStrCache*)refinfo->userinfo;
        if(cache)
        {
            auto foundIt = cache->found.find(strAddr);
            if(foundIt != cache->found.end())
            {
                strcpy_s(out, MAX_STRING_SIZE, foundIt->second.c_str());
                return true;
            }
            if(cache->missed.find(strAddr) != cache->missed.end())
                return false;
        }
        if(!RefStrCandidate(strAddr))
        {
            if(cache && cache->found.size() + cache->missed.size() < RefStrCache::MaxEntries)
                cache->missed.insert(strAddr);
            return false;
        }
        bool ok = DbgGetStringAt(strAddr, out);
        if(cache && cache->found.size() + cache->missed.size() < RefStrCache::MaxEntries)
        {
            if(ok)
                cache->found.emplace(strAddr, String(out));
            else
                cache->missed.insert(strAddr);
        }
        return ok;
    };

    if((basicinfo->type & TYPE_VALUE) == TYPE_VALUE)
    {
        if(getString(basicinfo->value.value, string))
            addRef(basicinfo->value.value);
    }
    if((basicinfo->type & TYPE_MEMORY) == TYPE_MEMORY)
    {
        if(getString(basicinfo->memory.value, string))
            addRef(basicinfo->memory.value);
    }
    return false;
}

// Per-search memoization for cbRefFuncPtr (same address referenced repeatedly).
struct RefFuncPtrCache
{
    std::unordered_map<duint, bool> isCodePage;
    static const size_t MaxEntries = 1 << 22;
};

static bool cbRefFuncPtr(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(50, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Function pointer")));
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Label")));
        GuiReferenceSetSearchStartCol(2); //only search the function pointers
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    bool found = false;
    if(basicinfo->branch) //we doesn't look for function pointers in jmp & calls
        return false;
    auto addRef = [&](duint pointer)
    {
        char addrText[20] = "";
        sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
        ensureRefRowCapacity(refinfo);
        GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
        char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
        if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
            GuiReferenceSetCellContent(refinfo->refcount, 1, disassembly);
        else
            GuiReferenceSetCellContent(refinfo->refcount, 1, disasm->InstructionText().c_str());
        char label[MAX_LABEL_SIZE];
        sprintf_s(addrText, "%p", (void*)pointer);
        memset(label, 0, sizeof(label));
        DbgGetLabelAt(pointer, SEG_DEFAULT, label);
        GuiReferenceSetCellContent(refinfo->refcount, 2, addrText);
        GuiReferenceSetCellContent(refinfo->refcount, 3, label);
        refinfo->refcount++;
    };
    auto isCodePage = [refinfo](duint addr) -> bool
    {
        RefFuncPtrCache* cache = (RefFuncPtrCache*)refinfo->userinfo;
        if(cache)
        {
            auto it = cache->isCodePage.find(addr);
            if(it != cache->isCodePage.end())
                return it->second;
        }
        bool ok = MemIsCodePage(addr, false);
        if(cache && cache->isCodePage.size() < RefFuncPtrCache::MaxEntries)
            cache->isCodePage.emplace(addr, ok);
        return ok;
    };

    if((basicinfo->type & TYPE_VALUE) == TYPE_VALUE)
    {
        if(isCodePage(basicinfo->value.value))
            addRef(basicinfo->value.value);
    }
    if((basicinfo->type & TYPE_MEMORY) == TYPE_MEMORY)
    {
        if(isCodePage(basicinfo->memory.value))
            addRef(basicinfo->memory.value);
    }
    return false;
}

bool cbInstrRefStr(int argc, char* argv[])
{
    SearchTimer ticks;
    duint addr;
    duint size = 0;
    String TranslatedString;

    // If not specified, assume CURRENT_REGION by default
    if(argc < 2 || !valfromstring(argv[1], &addr, true))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    if(argc >= 3)
        if(!valfromstring(argv[2], &size, true))
            size = 0;

    duint refFindType = CURRENT_REGION;
    if(argc >= 4 && valfromstring(argv[3], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE && refFindType != USER_MODULES && refFindType != SYSTEM_MODULES && refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    TranslatedString = GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Strings"));
    RefStrCache cache;
    int found = RefFind(addr, size, cbRefStr, &cache, false, TranslatedString.c_str(), (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u string(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    return true;
}

bool cbInstrRefFuncionPointer(int argc, char* argv[])
{
    SearchTimer ticks;
    duint addr;
    duint size = 0;
    String TranslatedString;

    // If not specified, assume CURRENT_REGION by default
    if(argc < 2 || !valfromstring(argv[1], &addr, true))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    if(argc >= 3)
        if(!valfromstring(argv[2], &size, true))
            size = 0;

    duint refFindType = CURRENT_REGION;
    if(argc >= 4 && valfromstring(argv[3], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE && refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    TranslatedString = GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Function pointers"));
    RefFuncPtrCache cache;
    int found = RefFind(addr, size, cbRefFuncPtr, &cache, false, TranslatedString.c_str(), (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u function pointer(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    return true;
}

// Last-module range cache for cbModCallFind: the sweep visits addresses in increasing
// order, so the containing module only changes at boundaries. Avoids two locked module-map
// lookups (ModBaseFromAddr + ModSizeFromAddr) per instruction.
struct ModCallCache
{
    duint low = 0;
    duint high = 0; // [low, high)
    duint base = 0;
    duint size = 0;
    // jmp-thunk resolution memo: thunk address -> {caller module base, resolved API address
    // (0 = internal/none)}. The caller base matters because "outside the module" is judged
    // against it. Import thunks are hit by every call site of the same API.
    std::unordered_map<duint, std::pair<duint, duint>> thunkTargets;
    // Symbolic-name memo: API address -> SymGetSymbolicName result (thousands of call sites
    // typically target a much smaller set of distinct APIs).
    std::unordered_map<duint, String> symbolicNames;
    // Last module-name lookup (rows are emitted in sweep order, mostly same-module runs).
    duint nameBase = 0;
    char nameBuf[MAX_MODULE_SIZE] = "";
};

static bool cbModCallFind(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(20, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Module")));
        GuiReferenceAddColumn(50, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceAddColumn(0, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Destination")));
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    duint foundaddr = 0;
    char label[MAX_LABEL_SIZE] = "";
    char module[MAX_MODULE_SIZE] = "";
    const duint instrAddr = (duint)disasm->Address();
    ModCallCache* cache = (ModCallCache*)refinfo->userinfo;
    duint base = 0, size = 0;
    if(cache && cache->base && instrAddr >= cache->low && instrAddr < cache->high)
    {
        base = cache->base;
        size = cache->size;
    }
    else
    {
        base = ModBaseFromAddr(instrAddr);
        if(!base)
            base = MemFindBaseAddr(instrAddr, &size);
        else
            size = ModSizeFromAddr(base);
        if(cache && base && size)
        {
            cache->low = base;
            cache->high = base + size;
            cache->base = base;
            cache->size = size;
        }
    }
    if(!base || !size)
        return false; //__debugbreak
    if(basicinfo->call || disasm->GetId() == ZYDIS_MNEMONIC_JMP) //we are looking for calls and tail calls
    {
        if(basicinfo->addr && MemIsValidReadPtr(basicinfo->addr, true))
        {
            if(basicinfo->addr < base || basicinfo->addr >= base + size) //call api
                foundaddr = basicinfo->addr;
            else //call [jmp.api]
            {
                bool resolved = false;
                if(cache)
                {
                    auto it = cache->thunkTargets.find(basicinfo->addr);
                    if(it != cache->thunkTargets.end() && it->second.first == base)
                    {
                        foundaddr = it->second.second;
                        resolved = true;
                    }
                }
                if(!resolved)
                {
                    BASIC_INSTRUCTION_INFO info;
                    memset(&info, 0, sizeof(BASIC_INSTRUCTION_INFO));
                    if(disasmfast(basicinfo->addr, &info, true) && info.branch && !info.call && info.memory.value) //jmp [addr]
                    {
                        duint memaddr;
                        if(MemRead(info.memory.value, &memaddr, sizeof(memaddr), nullptr, true))
                        {
                            if((memaddr < base || memaddr >= base + size) && MemIsValidReadPtr(memaddr, true))
                                foundaddr = memaddr;
                        }
                    }
                    if(cache && cache->thunkTargets.size() < (1 << 22))
                        cache->thunkTargets.emplace(basicinfo->addr, std::make_pair(base, foundaddr));
                }
            }
        }
    }
    switch(disasm->GetId())
    {
    case ZYDIS_MNEMONIC_CALL: //call dword ptr: [&api]
    case ZYDIS_MNEMONIC_JMP: //jmp dword ptr: [&api]
    case ZYDIS_MNEMONIC_MOV: //mov reg, dword ptr:[&api]
        if(!foundaddr && basicinfo->memory.value)
        {
            duint memaddr;
            if(MemRead(basicinfo->memory.value, &memaddr, sizeof(memaddr), nullptr, true))
            {
                if((memaddr < base || memaddr >= base + size) && ModBaseFromAddr(memaddr))
                    foundaddr = memaddr;
            }
        }
        break;
    default:
        break;
    }
    if(foundaddr)
    {
        char addrText[20] = "";
        char modNameLocal[MAX_MODULE_SIZE] = "";
        const char* modName = modNameLocal;
        if(cache && cache->nameBase == base)
        {
            modName = cache->nameBuf;
        }
        else
        {
            ModNameFromAddr(base, modNameLocal, true);
            if(cache)
            {
                cache->nameBase = base;
                strcpy_s(cache->nameBuf, modNameLocal);
                modName = cache->nameBuf;
            }
        }

        sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
        ensureRefRowCapacity(refinfo);
        GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
        GuiReferenceSetCellContent(refinfo->refcount, 1, modName);
        char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
        if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
        {
            GuiReferenceSetCellContent(refinfo->refcount, 2, disassembly);
        }
        else
        {
            GuiReferenceSetCellContent(refinfo->refcount, 2, disasm->InstructionText().c_str());
        }
        String symbolicName;
        bool haveSymbolic = false;
        if(cache)
        {
            auto it = cache->symbolicNames.find(foundaddr);
            if(it != cache->symbolicNames.end())
            {
                symbolicName = it->second;
                haveSymbolic = true;
            }
        }
        if(!haveSymbolic)
        {
            symbolicName = SymGetSymbolicName(foundaddr);
            if(cache && cache->symbolicNames.size() < (1 << 22))
                cache->symbolicNames.emplace(foundaddr, symbolicName);
        }
        GuiReferenceSetCellContent(refinfo->refcount, 3, symbolicName.c_str());
    }
    return foundaddr != 0;
}

bool cbInstrModCallFind(int argc, char* argv[])
{
    duint addr;
    if(argc < 2 || !valfromstring(argv[1], &addr, true))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    duint size = 0;
    if(argc >= 3)
        if(!valfromstring(argv[2], &size, true))
            size = 0;

    duint refFindType = CURRENT_REGION;
    if(argc >= 4 && valfromstring(argv[3], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE && refFindType != USER_MODULES && refFindType != SYSTEM_MODULES && refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    SearchTimer ticks;
    String Calls = GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Calls"));
    ModCallCache cache;
    int found = RefFind(addr, size, cbModCallFind, &cache, false, Calls.c_str(), (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u call(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    return true;
}

struct GUIDHashObject
{
    inline size_t operator()(const GUID & ref) const
    {
        size_t* p = (size_t*)&ref;
#ifdef _WIN64
        static_assert(sizeof(size_t) == 8, "The system is not 64-bit!");
        return p[0] + p[1];
#else //x86
        static_assert(sizeof(size_t) == 4, "The system is not 32-bit!");
        return p[0] + p[1] + p[2] + p[3];
#endif //_WIN64
    };
};

struct GUIDEqualObject
{
    inline bool operator()(const GUID & a, const GUID & b) const
    {
        return memcmp(&a, &b, sizeof(GUID)) == 0;
    };
};

class GUIDInfo
{
public:
    String ProgId;
    String Description;
    String Path;
    GUIDInfo(const GUID & ref, HKEY CLSID)
    {
        wchar_t subkey[40];
        HKEY hKey;
        StringFromGUID2(ref, subkey, 40);
        if(RegOpenKeyExW(CLSID, subkey, 0, KEY_READ, &hKey) == ERROR_SUCCESS)
        {
            Description = ReadValue(nullptr, hKey);
            HKEY hProgIdKey;
            if(RegOpenKeyExW(hKey, L"ProgId", 0, KEY_READ, &hProgIdKey) == ERROR_SUCCESS)
            {
                ProgId = ReadValue(nullptr, hProgIdKey);
                RegCloseKey(hProgIdKey);
            }
            else
            {
                ProgId = "";
            }
            HKEY hPathKey;
            if(RegOpenKeyExW(hKey, L"InprocServer32", 0, KEY_READ, &hPathKey) == ERROR_SUCCESS)
            {
                Path = ReadValue(nullptr, hPathKey);
                RegCloseKey(hPathKey);
            }
            else
            {
                Path = "";
            }
            RegCloseKey(hKey);
        }
    }
private:
    String ReadValue(const wchar_t* name, HKEY hKey)
    {
        DWORD regType = 0;
        DWORD cbData = 0;
        if(RegQueryValueExW(hKey, name, nullptr, &regType, nullptr, &cbData))
            return "";
        if(regType != REG_SZ)
            return "";
        Memory<wchar_t*> buffer(cbData + 2, "GUIDInfo::ReadValue");
        buffer()[cbData / 2] = 0; //ensure the buffer is null-terminated
        if(RegQueryValueExW(hKey, name, nullptr, nullptr, reinterpret_cast<LPBYTE>(buffer()), &cbData))
            return "";
        return StringUtils::Utf16ToUtf8(buffer());
    }
};

struct GUIDRefInfo
{
    std::unordered_map<GUID, size_t, GUIDHashObject, GUIDEqualObject>* allRegisteredGUIDs;
    std::vector<GUIDInfo>* allQueriedGUIDs;
    HKEY CLSID;
    // Addresses already probed and found not to hold a registered GUID (positive hits are
    // rare and cheap via the map lookup; misses cost a 76-byte process read each).
    std::unordered_set<duint> checkedMisses;
};

static bool cbGUIDFind(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
{
    if(!disasm || !basicinfo) //initialize
    {
        GuiReferenceInitialize(refinfo->name);
        GuiReferenceAddColumn(2 * sizeof(duint), GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Address")));
        GuiReferenceAddColumn(50, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Disassembly")));
        GuiReferenceAddColumn(40, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "GUID")));
        GuiReferenceAddColumn(20, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "ProgId")));
        GuiReferenceAddColumn(40, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Path")));
        GuiReferenceAddColumn(40, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Description")));
        GuiReferenceSetRowCount(0);
        GuiReferenceReloadData();
        return true;
    }
    duint value = 0;
    if(basicinfo->branch) //cannot branch to a GUID
        return false;
    GUIDRefInfo* refInfo = reinterpret_cast<GUIDRefInfo*>(refinfo->userinfo);
    if((basicinfo->type & TYPE_VALUE) == TYPE_VALUE)
        value = basicinfo->value.value;
    if((basicinfo->type & TYPE_MEMORY) == TYPE_MEMORY)
        value = basicinfo->memory.value;
    if((basicinfo->type & TYPE_ADDR) == TYPE_ADDR)
        value = basicinfo->addr;
    if(value && refInfo->checkedMisses.find(value) != refInfo->checkedMisses.end())
        return false;
    GUID guid;
    unsigned char membuffer[38 * 2];
    bool found = false;
    memset(&membuffer, 0, sizeof(membuffer));
    if(MemRead(value, &membuffer, sizeof(membuffer), nullptr, true))
    {
        std::unordered_map<GUID, size_t, GUIDHashObject, GUIDEqualObject>::iterator iterator;
        if(membuffer[0] == '{' && membuffer[37] == '}' && membuffer[24] == '-' && membuffer[9] == '-' && membuffer[14] == '-' && membuffer[19] == '-')
        {
            //very likely a ASCII string representation of GUID
            wchar_t wideguid[39];
            for(size_t i = 0; i < 38; i++)
                wideguid[i] = membuffer[i];
            wideguid[38] = 0;
            if(CLSIDFromString(wideguid, &guid) == S_OK)
            {
                iterator = refInfo->allRegisteredGUIDs->find(guid);
                if(iterator != refInfo->allRegisteredGUIDs->end())
                    found = true;
            }
        }
        if(!found)
        {
            wchar_t* wideguid = reinterpret_cast<wchar_t*>(membuffer);
            if(wideguid[0] == L'{' && wideguid[37] == L'}' && wideguid[24] == L'-' && wideguid[9] == L'-' && wideguid[14] == L'-' && wideguid[19] == L'-')
            {
                //very likely a Unicode string representation of GUID
                if(CLSIDFromString(wideguid, &guid) == S_OK)
                {
                    iterator = refInfo->allRegisteredGUIDs->find(guid);
                    if(iterator != refInfo->allRegisteredGUIDs->end())
                        found = true;
                }
            }
        }
        if(!found)
        {
            memcpy(&guid, membuffer, sizeof(guid));
            iterator = refInfo->allRegisteredGUIDs->find(guid);
            if(iterator != refInfo->allRegisteredGUIDs->end())
                found = true;
        }
        if(found)
        {
            char addrText[20] = "";
            sprintf_s(addrText, "%p", (void*)(duint)disasm->Address());
            ensureRefRowCapacity(refinfo);
            GuiReferenceSetCellContent(refinfo->refcount, 0, addrText);
            char disassembly[GUI_MAX_DISASSEMBLY_SIZE] = "";
            if(GuiGetDisassembly((duint)disasm->Address(), disassembly))
                GuiReferenceSetCellContent(refinfo->refcount, 1, disassembly);
            else
                GuiReferenceSetCellContent(refinfo->refcount, 1, disasm->InstructionText().c_str());
            wchar_t guidText[40];
            StringFromGUID2(guid, guidText, 40);
            GuiReferenceSetCellContent(refinfo->refcount, 2, StringUtils::Utf16ToUtf8(guidText).c_str());
            size_t infoIndex = iterator->second;
            if(infoIndex == 0)
            {
                refInfo->allQueriedGUIDs->push_back(GUIDInfo(guid, refInfo->CLSID));
                infoIndex = refInfo->allQueriedGUIDs->size();
                refInfo->allRegisteredGUIDs->at(guid) = infoIndex;
            }
            infoIndex--;
            GuiReferenceSetCellContent(refinfo->refcount, 3, refInfo->allQueriedGUIDs->at(infoIndex).ProgId.c_str());
            GuiReferenceSetCellContent(refinfo->refcount, 4, refInfo->allQueriedGUIDs->at(infoIndex).Path.c_str());
            GuiReferenceSetCellContent(refinfo->refcount, 5, refInfo->allQueriedGUIDs->at(infoIndex).Description.c_str());
        }
    }
    if(!found && value && refInfo->checkedMisses.size() < (1 << 22))
        refInfo->checkedMisses.insert(value);
    return found;
}

bool cbInstrGUIDFind(int argc, char* argv[])
{
    SearchTimer ticks;
    duint addr;
    duint size = 0;
    String TranslatedString;
    std::unordered_map<GUID, size_t, GUIDHashObject, GUIDEqualObject> allRegisteredGUIDs;
    std::vector<GUIDInfo> allQueriedGUIDs;
    GUIDRefInfo refInfo;

    // If not specified, assume CURRENT_REGION by default
    if(argc < 2 || !valfromstring(argv[1], &addr, true))
        addr = GetContextDataEx(hActiveThread, UE_CIP);
    if(argc >= 3)
        if(!valfromstring(argv[2], &size, true))
            size = 0;

    duint refFindType = CURRENT_REGION;
    if(argc >= 4 && valfromstring(argv[3], &refFindType, true))
        if(refFindType != CURRENT_REGION && refFindType != CURRENT_MODULE && refFindType != ALL_MODULES)
            refFindType = CURRENT_REGION;

    HKEY CLSID;
    if(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID", 0, KEY_READ, &CLSID))
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "RegOpenKeyExW() failed. Cannot enumerate GUIDs."));
        return false;
    }

    // Enumerating HKCR\CLSID (thousands of keys) dominated small-scope GUID searches and
    // was repeated on every invocation. The registered-GUID set is cached for the process
    // lifetime; GUIDInfo details are still read live per found GUID below.
    static std::vector<GUID> cachedRegisteredGuids;
    static bool cachedGuidsBuilt = false;
    if(!cachedGuidsBuilt)
    {
        wchar_t subkeyName[40];
        subkeyName[39] = 0;
        DWORD i = 0;
        DWORD subkeyNameLen = 40;
        LONG result;
        while(result = RegEnumKeyExW(CLSID, i++, subkeyName, &subkeyNameLen, nullptr, nullptr, nullptr, nullptr), result == ERROR_SUCCESS || result == ERROR_MORE_DATA)
        {
            if(subkeyNameLen == 38 && result != ERROR_MORE_DATA)
            {
                if(subkeyName[0] == '{' && subkeyName[37] == '}' && subkeyName[24] == '-' && subkeyName[9] == '-' && subkeyName[14] == '-' && subkeyName[19] == '-')
                {
                    //very likely a GUID
                    GUID temp;
                    if(CLSIDFromString(subkeyName, &temp) == S_OK)
                        cachedRegisteredGuids.push_back(temp);
                }
            }
            subkeyNameLen = 40;
            subkeyName[39] = 0;
        }
        cachedGuidsBuilt = true;
    }
    for(const auto & guid : cachedRegisteredGuids)
        allRegisteredGUIDs.emplace(guid, 0);
    refInfo.allQueriedGUIDs = &allQueriedGUIDs;
    refInfo.allRegisteredGUIDs = &allRegisteredGUIDs;
    refInfo.CLSID = CLSID;

    TranslatedString = GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "GUID"));
    int found = RefFind(addr, size, cbGUIDFind, &refInfo, false, TranslatedString.c_str(), (REFFINDTYPE)refFindType, false);
    ticks.StopTimer();
    dprintf(QT_TRANSLATE_NOOP("DBG", "%u GUID(s) in %ums\n"), DWORD(found), ticks.GetTicks());
    varset("$result", found, false);
    RegCloseKey(CLSID);
    return true;
}

bool cbInstrSetMaxFindResult(int argc, char* argv[])
{
    if(IsArgumentsLessThan(argc, 2))
        return false;
    duint num;
    if(!valfromstring(argv[1], &num))
    {
        dprintf(QT_TRANSLATE_NOOP("DBG", "Invalid expression: \"%s\""), argv[1]);
        return false;
    }
    maxFindResults = int(num & 0x7FFFFFFF);
    return true;
}
