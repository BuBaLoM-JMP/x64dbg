/**
 @file reference.cpp

 @brief Implements the reference class.
 */

#include "reference.h"
#include "encodemap.h"
#include "memory.h"
#include "console.h"
#include "module.h"
#include "threading.h"

/**
@brief RefFind Find reference to the buffer by a given criterion.
@param Address The base address of the buffer
@param Size The size of the buffer
@param Callback The callback that is invoked to identify whether an instruction satisfies the criterion. prototype: bool callback(Zydis* disasm, BASIC_INSTRUCTION_INFO* basicinfo, REFINFO* refinfo)
@param UserData The data that will be passed to Callback
@param Silent If true, no log will be outputed.
@param Name The name of the reference criterion. Not null.
@param type The type of the memory buffer. Possible values:CURRENT_REGION,CURRENT_MODULE,ALL_MODULES
@param disasmText If false, disassembled text will not be available.
*/
int RefFind(duint Address, duint Size, CBREF Callback, void* UserData, bool Silent, const char* Name, REFFINDTYPE type, bool disasmText)
{
    char fullName[deflen];
    char moduleName[MAX_MODULE_SIZE];
    duint scanStart, scanSize;
    REFINFO refInfo;
    refInfo.rowCapacity = 0;

    if(type == CURRENT_REGION) // Search in current Region
    {
        duint regionSize = 0;
        duint regionBase = MemFindBaseAddr(Address, &regionSize, true);

        // If the memory page wasn't found, fail
        if(!regionBase || !regionSize)
        {
            if(!Silent)
                dprintf(QT_TRANSLATE_NOOP("DBG", "Invalid memory page 0x%p\n"), Address);

            return 0;
        }

        // Assume the entire range is used
        scanStart = regionBase;
        scanSize  = regionSize;

        // Otherwise use custom boundaries if size was supplied
        if(Size)
        {
            duint maxsize = Size - (Address - regionBase);

            // Make sure the size fits in one page
            scanStart = Address;
            scanSize  = std::min(Size, maxsize);
        }

        // Determine the full module name
        if(ModNameFromAddr(scanStart, moduleName, true))
            sprintf_s(fullName, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "%s (Region %s)")), Name, moduleName);
        else
            sprintf_s(fullName, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "%s (Region %p)")), Name, scanStart);

        // Initialize disassembler
        Zydis zydis;

        // Allow an "initialization" notice
        refInfo.refcount = 0;
        refInfo.userinfo = UserData;
        refInfo.name = fullName;

        RefFindInRange(scanStart, scanSize, Callback, UserData, Silent, refInfo, zydis, true, [](int percent)
        {
            GuiReferenceSetCurrentTaskProgress(percent, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Region Search")));
            GuiReferenceSetProgress(percent);
        }, disasmText);
    }
    else if(type == CURRENT_MODULE) // Search in current Module
    {
        SHARED_ACQUIRE(LockModules);
        auto modInfo = ModInfoFromAddr(Address);

        if(!modInfo)
        {
            if(!Silent)
                dprintf(QT_TRANSLATE_NOOP("DBG", "Couldn't locate module for 0x%p\n"), Address);

            return 0;
        }

        duint modBase = modInfo->base;
        duint modSize = modInfo->size;

        SHARED_RELEASE();

        scanStart = modBase;
        scanSize  = modSize;

        // Determine the full module name
        if(ModNameFromAddr(scanStart, moduleName, true))
            sprintf_s(fullName, "%s (%s)", Name, moduleName);
        else
            sprintf_s(fullName, "%s (%p)", Name, (void*)scanStart);

        // Initialize disassembler
        Zydis zydis;

        // Allow an "initialization" notice
        refInfo.refcount = 0;
        refInfo.userinfo = UserData;
        refInfo.name = fullName;

        RefFindInRange(scanStart, scanSize, Callback, UserData, Silent, refInfo, zydis, true, [](int percent)
        {
            GuiReferenceSetCurrentTaskProgress(percent, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "Module Search")));
            GuiReferenceSetProgress(percent);
        }, disasmText);
    }
    else if(type == USER_MODULES)  // Search in All User Modules
    {
        bool initCallBack = true;

        struct RefModInfo
        {
            duint base;
            duint size;
            char name[MAX_MODULE_SIZE];
        };
        std::vector<RefModInfo> modList;
        ModEnum([&modList](const MODINFO & mod)
        {
            RefModInfo info;
            info.base = mod.base;
            info.size = mod.size;
            strncpy_s(info.name, mod.name, _TRUNCATE);
            strncat_s(info.name, mod.extension, _TRUNCATE);
            modList.push_back(info);
        });

        if(!modList.size())
        {
            if(!Silent)
                dprintf(QT_TRANSLATE_NOOP("DBG", "Couldn't get module list"));

            return 0;
        }

        // Initialize disassembler
        Zydis zydis;

        // Determine the full module
        sprintf_s(fullName, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "User Modules (%s)")), Name);

        // Allow an "initialization" notice
        refInfo.refcount = 0;
        refInfo.userinfo = UserData;
        refInfo.name = fullName;

        for(duint i = 0; i < modList.size(); i++)
        {
            int party = ModGetParty(duint(modList[i].base));
            if(party != mod_user)
                continue;
            scanStart = modList[i].base;
            scanSize = modList[i].size;

            RefFindInRange(scanStart, scanSize, Callback, UserData, Silent, refInfo, zydis, initCallBack, [&i, &modList](int percent)
            {
                float fPercent = (float)percent / 100.f;
                float fTotalPercent = ((float)i + fPercent) / (float)modList.size();

                int totalPercent = (int)floor(fTotalPercent * 100.f);

                GuiReferenceSetCurrentTaskProgress(percent, modList[i].name);
                GuiReferenceSetProgress(totalPercent);
            }, disasmText);

            initCallBack = false;
        }
    }
    else if(type == SYSTEM_MODULES)  // Search in All System Modules
    {
        bool initCallBack = true;

        struct RefModInfo
        {
            duint base;
            duint size;
            char name[MAX_MODULE_SIZE];
        };
        std::vector<RefModInfo> modList;
        ModEnum([&modList](const MODINFO & mod)
        {
            RefModInfo info;
            info.base = mod.base;
            info.size = mod.size;
            strncpy_s(info.name, mod.name, _TRUNCATE);
            strncat_s(info.name, mod.extension, _TRUNCATE);
            modList.push_back(info);
        });

        if(!modList.size())
        {
            if(!Silent)
                dprintf(QT_TRANSLATE_NOOP("DBG", "Couldn't get module list"));

            return 0;
        }

        // Initialize disassembler
        Zydis zydis;

        // Determine the full module
        sprintf_s(fullName, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "System Modules (%s)")), Name);

        // Allow an "initialization" notice
        refInfo.refcount = 0;
        refInfo.userinfo = UserData;
        refInfo.name = fullName;

        for(duint i = 0; i < modList.size(); i++)
        {
            int party = ModGetParty(duint(modList[i].base));
            if(party != mod_system)
                continue;
            scanStart = modList[i].base;
            scanSize = modList[i].size;


            RefFindInRange(scanStart, scanSize, Callback, UserData, Silent, refInfo, zydis, initCallBack, [&i, &modList](int percent)
            {
                float fPercent = (float)percent / 100.f;
                float fTotalPercent = ((float)i + fPercent) / (float)modList.size();

                int totalPercent = (int)floor(fTotalPercent * 100.f);

                GuiReferenceSetCurrentTaskProgress(percent, modList[i].name);
                GuiReferenceSetProgress(totalPercent);
            }, disasmText);
            initCallBack = false;
        }
    }
    else if(type == ALL_MODULES) // Search in all Modules
    {
        bool initCallBack = true;

        struct RefModInfo
        {
            duint base;
            duint size;
            char name[MAX_MODULE_SIZE];
        };
        std::vector<RefModInfo> modList;
        ModEnum([&modList](const MODINFO & mod)
        {
            RefModInfo info;
            info.base = mod.base;
            info.size = mod.size;
            strncpy_s(info.name, mod.name, _TRUNCATE);
            strncat_s(info.name, mod.extension, _TRUNCATE);
            modList.push_back(info);
        });

        if(!modList.size())
        {
            if(!Silent)
                dprintf(QT_TRANSLATE_NOOP("DBG", "Couldn't get module list"));

            return 0;
        }

        // Initialize disassembler
        Zydis zydis;

        // Determine the full module
        sprintf_s(fullName, GuiTranslateText(QT_TRANSLATE_NOOP("DBG", "All Modules (%s)")), Name);

        // Allow an "initialization" notice
        refInfo.refcount = 0;
        refInfo.userinfo = UserData;
        refInfo.name = fullName;

        for(duint i = 0; i < modList.size(); i++)
        {
            scanStart = modList[i].base;
            scanSize = modList[i].size;

            if(i != 0)
                initCallBack = false;

            RefFindInRange(scanStart, scanSize, Callback, UserData, Silent, refInfo, zydis, initCallBack, [&i, &modList](int percent)
            {
                float fPercent = (float)percent / 100.f;
                float fTotalPercent = ((float)i + fPercent) / (float)modList.size();

                int totalPercent = (int)floor(fTotalPercent * 100.f);

                GuiReferenceSetCurrentTaskProgress(percent, modList[i].name);
                GuiReferenceSetProgress(totalPercent);
            }, disasmText);
        }
    }
    else
        return 0;

    // Trim the batched row capacity (see ensureRefRowCapacity in cmd-searching.cpp) to the
    // exact result count before the final reload.
    GuiReferenceSetRowCount(refInfo.refcount);
    GuiReferenceSetProgress(100);
    GuiReferenceReloadData();
    return refInfo.refcount;
}

int RefFindInRange(duint scanStart, duint scanSize, CBREF Callback, void* UserData, bool Silent, REFINFO & refInfo, Zydis & zydis, bool initCallBack, const CBPROGRESS & cbUpdateProgress, bool disasmText)
{
    if(scanSize == 0)
    {
        if(!Silent)
            dprintf(QT_TRANSLATE_NOOP("DBG", "Invalid scan size 0 passed to RefFindInRange\n"));
        return 0;
    }

    // Allocate and read a buffer from the remote process
    Memory<unsigned char*> data(scanSize, "reffind:data");

    memset(data(), 0xCC, data.size());
    MemReadDumb(scanStart, data(), scanSize);

    if(initCallBack)
        Callback(0, 0, &refInfo);

    // Encode-map cache. EncodeMapGetType() resolves the segment through the memory map and
    // the encode-map hash table (two locked lookups) on every call; invoking it for every
    // instruction dominated the whole search. Resolve the segment's encode map once and
    // index it directly while the sweep stays inside it. Segments without a map are cached
    // negatively and re-checked after 1 MiB, in case analysis creates a map mid-scan.
    struct EncodeTypeCache
    {
        uint8_t* buffer = nullptr; // reference-counted via EncodeMapGetBuffer/ReleaseBuffer
        duint base = 0;
        duint end = 0; // cached answers are valid for addresses in [base, end)
        duint recheckAt = 0; // negative cache: re-resolve at (or after) this address

        ~EncodeTypeCache()
        {
            if(buffer)
                EncodeMapReleaseBuffer(buffer);
        }

        ENCODETYPE typeAt(duint addr)
        {
            if(addr >= base && addr < end && addr < recheckAt)
                return buffer ? ENCODETYPE(buffer[addr - base]) : enc_unknown;

            if(buffer)
            {
                EncodeMapReleaseBuffer(buffer);
                buffer = nullptr;
            }
            base = 0;
            end = 0;
            recheckAt = 0;

            duint segSize = 0;
            duint segBase = MemFindBaseAddr(addr, &segSize);
            if(!segBase || !segSize)
                return EncodeMapGetType(addr, 0); // no segment: keep the original lookup

            duint mapSize = 0;
            uint8_t* mapBuffer = (uint8_t*)EncodeMapGetBuffer(addr, &mapSize, false);
            base = segBase;
            if(mapBuffer && mapSize)
            {
                buffer = mapBuffer;
                end = segBase + std::min(mapSize, segSize);
                recheckAt = end;
                return ENCODETYPE(buffer[addr - base]);
            }

            // No encode map for this segment: every address in it reports enc_unknown.
            end = segBase + segSize;
            recheckAt = std::min(end, addr + (duint)(1 << 20));
            return enc_unknown;
        }
    };
    EncodeTypeCache encodeCache;

    const unsigned char* scanData = data();
    int lastPercent = -1;
    duint addr = scanStart;
    for(duint i = 0; i < scanSize;)
    {
        // Report progress only when the integer percent actually changes. (The old
        // "i % percentCount" test fired irregularly and divided by zero for scanSize < 500.)
        int percent = int((i * 100) / scanSize);
        if(percent != lastPercent)
        {
            lastPercent = percent;
            cbUpdateProgress(percent);
        }

        // Disassemble the instruction. Prevent going past the boundary. When the caller does
        // not need formatted text, Decode() skips the Zydis formatter entirely;
        // InstructionText() still works afterwards (it formats lazily) for the rare
        // callback fallbacks that display a result.
        int disasmMaxSize = std::min(MAX_DISASM_BUFFER, (int)(scanSize - i));
        int disasmLen = 1;

        auto type = encodeCache.typeAt(addr);
        switch(type)
        {
        case enc_unknown:
        case enc_code:
        case enc_junk:
        case enc_middle:
            if(disasmText ? zydis.Disassemble(addr, scanData + i, disasmMaxSize)
                         : zydis.Decode(addr, scanData + i, disasmMaxSize))
            {
                BASIC_INSTRUCTION_INFO basicinfo;
                fillbasicinfo(&zydis, &basicinfo, disasmText);

                if(Callback(&zydis, &basicinfo, &refInfo))
                    refInfo.refcount++;

                disasmLen = zydis.Size();
            }
            break;
        default:
            disasmLen = (int)GetEncodeTypeSize(type);
            break;
        }

        if(disasmLen < 1)
            disasmLen = 1;
        addr += disasmLen;
        i += disasmLen;
    }

    cbUpdateProgress(100);
    return refInfo.refcount;
}
