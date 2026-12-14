#include "disasmheuristics.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <unordered_map>
#include <vector>

namespace DisasmHeuristics
{
    namespace
    {
        // ---- small helpers -------------------------------------------------

        ZydisRegister largestRegister(ZydisRegister reg)
        {
            if(reg == ZYDIS_REGISTER_NONE)
                return reg;
            auto largest = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
            return largest == ZYDIS_REGISTER_NONE ? reg : largest;
        }

        std::string hexAddress(Address address)
        {
            char buffer[32];
            std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(address));
            return buffer;
        }

        uint64_t maskForBits(unsigned bits)
        {
            if(bits >= 64)
                return ~uint64_t(0);
            if(bits == 0)
                return 0;
            return (uint64_t(1) << bits) - 1;
        }

        bool parityEven(uint8_t value)
        {
            unsigned count = 0;
            while(value)
            {
                count += value & 1;
                value >>= 1;
            }
            return (count & 1) == 0;
        }

        bool isFrameRegister(ZydisRegister reg)
        {
            switch(reg)
            {
            case ZYDIS_REGISTER_RBP:
            case ZYDIS_REGISTER_RBX:
            case ZYDIS_REGISTER_R12:
            case ZYDIS_REGISTER_R13:
            case ZYDIS_REGISTER_R14:
            case ZYDIS_REGISTER_R15:
            case ZYDIS_REGISTER_RSI:
            case ZYDIS_REGISTER_RDI:
                return true;
            default:
                return false;
            }
        }

        bool isStackPointer(ZydisRegister reg)
        {
            return reg == ZYDIS_REGISTER_RSP || reg == ZYDIS_REGISTER_ESP || reg == ZYDIS_REGISTER_SP;
        }

        // push rbp / push rbx / push r12 ... (classic frame setup)
        bool isPushFrameRegister(const Zydis & zydis)
        {
            if(zydis.GetId() != ZYDIS_MNEMONIC_PUSH || zydis.OpCount() == 0)
                return false;
            const auto & op = zydis[0];
            return op.type == ZYDIS_OPERAND_TYPE_REGISTER && isFrameRegister(op.reg.value);
        }

        bool isMovRbpRsp(const Zydis & zydis)
        {
            if(zydis.GetId() != ZYDIS_MNEMONIC_MOV || zydis.OpCount() < 2)
                return false;
            const auto & dst = zydis[0];
            const auto & src = zydis[1];
            return dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   largestRegister(dst.reg.value) == ZYDIS_REGISTER_RBP &&
                   largestRegister(src.reg.value) == ZYDIS_REGISTER_RSP;
        }

        bool isSubRspImm(const Zydis & zydis)
        {
            if(zydis.GetId() != ZYDIS_MNEMONIC_SUB || zydis.OpCount() < 2)
                return false;
            const auto & dst = zydis[0];
            const auto & src = zydis[1];
            return dst.type == ZYDIS_OPERAND_TYPE_REGISTER && isStackPointer(dst.reg.value) &&
                   src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        }

        bool isEndbr(const Zydis & zydis)
        {
            return zydis.GetId() == ZYDIS_MNEMONIC_ENDBR64 || zydis.GetId() == ZYDIS_MNEMONIC_ENDBR32;
        }

        bool isAddRspImm(const Zydis & zydis)
        {
            if(zydis.GetId() != ZYDIS_MNEMONIC_ADD || zydis.OpCount() < 2)
                return false;
            const auto & dst = zydis[0];
            const auto & src = zydis[1];
            return dst.type == ZYDIS_OPERAND_TYPE_REGISTER && isStackPointer(dst.reg.value) &&
                   src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        }

        bool isPopFrameRegister(const Zydis & zydis)
        {
            if(zydis.GetId() != ZYDIS_MNEMONIC_POP || zydis.OpCount() == 0)
                return false;
            const auto & op = zydis[0];
            return op.type == ZYDIS_OPERAND_TYPE_REGISTER && isFrameRegister(op.reg.value);
        }

        struct RegAccess
        {
            ZydisRegister reg;
            bool read;
            bool write;
            unsigned bits;
        };

        void collectRegAccesses(const Zydis & zydis, std::vector<RegAccess> & out)
        {
            out.clear();
            const auto count = zydis.TotalOpCount();
            for(uint8_t i = 0; i < count; i++)
            {
                const auto & op = zydis[i];
                if(op.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    bool read = false;
                    bool write = false;
                    switch(op.actions)
                    {
                    case ZYDIS_OPERAND_ACTION_READ:
                    case ZYDIS_OPERAND_ACTION_CONDREAD:
                        read = true;
                        break;
                    case ZYDIS_OPERAND_ACTION_WRITE:
                        write = true;
                        break;
                    case ZYDIS_OPERAND_ACTION_CONDWRITE:
                        // A conditional write keeps the old value when the
                        // condition is false, so the old value stays live.
                        read = write = true;
                        break;
                    case ZYDIS_OPERAND_ACTION_READWRITE:
                    case ZYDIS_OPERAND_ACTION_READ_CONDWRITE:
                    case ZYDIS_OPERAND_ACTION_CONDREAD_WRITE:
                        read = write = true;
                        break;
                    default:
                        break;
                    }
                    if(read || write)
                        out.push_back({ op.reg.value, read, write, op.size });
                }
                else if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    if(op.mem.base != ZYDIS_REGISTER_NONE)
                        out.push_back({ op.mem.base, true, false, 0 });
                    if(op.mem.index != ZYDIS_REGISTER_NONE)
                        out.push_back({ op.mem.index, true, false, 0 });
                    if(op.mem.segment != ZYDIS_REGISTER_NONE)
                        out.push_back({ op.mem.segment, true, false, 0 });
                }
            }
        }

        // Register names used by the opaque-predicate state.
        struct ConstReg
        {
            bool known = false;
            uint64_t value = 0;
            unsigned bits = 0;
        };

        struct CondState
        {
            bool valid = false;
            uint32_t eflags = 0; // known EFAGS bits in the standard x86 layout
        };

        const uint32_t kEflagsAllMask = (1u << 0) | (1u << 2) | (1u << 6) | (1u << 7) | (1u << 11);

        void setFlag(uint32_t & eflags, unsigned bit, bool value)
        {
            if(value)
                eflags |= (1u << bit);
            else
                eflags &= ~(1u << bit);
        }

        void setFlagsFromSub(uint32_t & eflags, uint64_t a, uint64_t b, uint64_t result, unsigned bits)
        {
            const uint64_t mask = maskForBits(bits);
            a &= mask;
            b &= mask;
            result &= mask;
            eflags = kEflagsAllMask;
            setFlag(eflags, 6, result == 0);                     // ZF
            setFlag(eflags, 7, ((result >> (bits - 1)) & 1) != 0); // SF
            setFlag(eflags, 2, parityEven(uint8_t(result & 0xFF))); // PF
            setFlag(eflags, 0, a < b);                           // CF
            setFlag(eflags, 11, ((a ^ b) & (a ^ result) & (uint64_t(1) << (bits - 1))) != 0); // OF
        }

        void setFlagsFromAdd(uint32_t & eflags, uint64_t a, uint64_t b, uint64_t result, unsigned bits)
        {
            const uint64_t mask = maskForBits(bits);
            a &= mask;
            b &= mask;
            result &= mask;
            eflags = kEflagsAllMask;
            setFlag(eflags, 6, result == 0);                     // ZF
            setFlag(eflags, 7, ((result >> (bits - 1)) & 1) != 0); // SF
            setFlag(eflags, 2, parityEven(uint8_t(result & 0xFF))); // PF
            setFlag(eflags, 0, bits >= 64 ? (result < a) : ((a + b) > mask)); // CF: carry out
            setFlag(eflags, 11, (((a ^ result) & (b ^ result)) & (uint64_t(1) << (bits - 1))) != 0); // OF
        }

        void setFlagsFromLogical(uint32_t & eflags, uint64_t result, unsigned bits)
        {
            const uint64_t mask = maskForBits(bits);
            result &= mask;
            eflags = kEflagsAllMask;
            setFlag(eflags, 6, result == 0);
            setFlag(eflags, 7, ((result >> (bits - 1)) & 1) != 0);
            setFlag(eflags, 2, parityEven(uint8_t(result & 0xFF)));
            setFlag(eflags, 0, false);
            setFlag(eflags, 11, false);
        }

        bool writesFlags(const Zydis & zydis)
        {
            uint8_t info[32];
            zydis.FlagInfo(info);
            for(size_t i = 1; i < 32; i++)
                if(info[i] & Zydis::RAIWrite)
                    return true;
            return false;
        }
    }

    const char* RegionKindName(RegionKind kind)
    {
        switch(kind)
        {
        case RegionKind::DeadCode:
            return "dead-code";
        case RegionKind::Junk:
            return "junk";
        case RegionKind::Overlap:
            return "overlap";
        default:
            return "?";
        }
    }

    const char* FindingTypeName(FindingType type)
    {
        switch(type)
        {
        case FindingType::OpaquePredicateTaken:
            return "opaque-predicate-taken";
        case FindingType::OpaquePredicateNotTaken:
            return "opaque-predicate-not-taken";
        case FindingType::CallPopGetPc:
            return "call-pop-getpc";
        case FindingType::PushRet:
            return "push-ret";
        case FindingType::DeadStore:
            return "dead-store";
        case FindingType::OverlappingInstruction:
            return "overlapping-instruction";
        case FindingType::JumpOverJunk:
            return "jump-over-junk";
        case FindingType::UselessInstruction:
            return "useless-instruction";
        case FindingType::JumpToNext:
            return "jump-to-next";
        default:
            return "?";
        }
    }

    Engine::Engine(const uint8_t* data, size_t size, Address base,
                   const std::vector<Range>& ranges, const Options& options)
        : mZydis(sizeof(void*) == 8), mData(data), mSize(size), mBase(base), mRanges(ranges), mOptions(options)
    {
        std::sort(mRanges.begin(), mRanges.end(), [](const Range & a, const Range & b)
        {
            return a.start < b.start;
        });
        std::vector<Range> merged;
        for(const auto & range : mRanges)
        {
            if(range.end <= range.start)
                continue;
            if(!merged.empty() && merged.back().executable == range.executable &&
               range.start <= merged.back().end)
            {
                merged.back().end = std::max(merged.back().end, range.end);
                continue;
            }
            merged.push_back(range);
        }
        mRanges.swap(merged);

        // A layout without executable ranges is treated as a flat code blob.
        bool hasExecutable = false;
        for(const auto & range : mRanges)
            if(range.executable)
                hasExecutable = true;
        mAllExecutable = !hasExecutable;

        // Packed-range detection by byte entropy. Real x86-64 code samples
        // around 5.5-6.8 bits/byte; compressed or encrypted payloads (the
        // SteamStub section in Steam-shipped binaries is the canonical
        // example: the entry point lives there while the game body stays
        // plain) sit at ~7.9+. Decoding such bytes as instructions and
        // classifying the result is meaningless, so packed ranges are
        // excluded from dead-code scanning and from findings.
        for(auto & range : mRanges)
        {
            if(!range.executable || range.end <= range.start || range.start < mBase)
                continue;
            const size_t begin = size_t(range.start - mBase);
            const size_t length = size_t(range.end - range.start);
            const size_t available = length <= mSize - begin ? length : mSize - begin;
            const size_t sampleSize = std::min<size_t>(available, 64 * 1024);
            if(sampleSize < 4096)
                continue;
            const size_t stride = std::max<size_t>(1, available / sampleSize);
            size_t histogram[256] = {};
            size_t sampled = 0;
            for(size_t off = begin; off < begin + available; off += stride)
            {
                histogram[mData[off]]++;
                sampled++;
            }
            if(sampled == 0)
                continue;
            double entropy = 0.0;
            for(size_t count : histogram)
            {
                if(count == 0)
                    continue;
                const double p = double(count) / double(sampled);
                entropy -= p * (std::log(p) / std::log(2.0));
            }
            if(entropy >= 7.8)
                range.packed = true;
        }

        mDecode.assign(mSize, 0);
        mCover.assign(mSize, CoverNone);
        mStartBits.assign((mSize + 63) / 64, 0);
    }

    bool Engine::InRange(Address address) const
    {
        return address >= mBase && (address - mBase) < Address(mSize);
    }

    bool Engine::IsExecutable(Address address) const
    {
        if(!InRange(address))
            return false;
        if(mAllExecutable)
            return true;
        for(const auto & range : mRanges)
            if(range.executable && address >= range.start && address < range.end)
                return true;
        return false;
    }

    bool Engine::isStart(Address address) const
    {
        if(!InRange(address))
            return false;
        const size_t offset = size_t(address - mBase);
        return (mStartBits[offset >> 6] >> (offset & 63)) & 1;
    }

    void Engine::markStart(Address address)
    {
        if(!InRange(address))
            return;
        const size_t offset = size_t(address - mBase);
        mStartBits[offset >> 6] |= (uint64_t(1) << (offset & 63));
    }

    void Engine::markCover(Address address, size_t length, Cover cover)
    {
        if(!InRange(address))
            return;
        size_t offset = size_t(address - mBase);
        const size_t end = std::min<size_t>(offset + length, mSize);
        for(; offset < end; offset++)
            mCover[offset] = cover;
    }

    bool Engine::DecodeAt(Address address, uint8_t* length, uint8_t* flags) const
    {
        if(length)
            *length = 0;
        if(flags)
            *flags = 0;
        if(!InRange(address))
            return false;
        const size_t offset = size_t(address - mBase);
        const uint8_t packed = mDecode[offset];
        if(packed == kInvalid)
            return false;
        if(packed == 0)
        {
            Decoded decoded;
            if(!decode(address, decoded))
                return false;
            if(length)
                *length = decoded.length;
            if(flags)
                *flags = decoded.flags;
            return true;
        }
        if(length)
            *length = packed & 0xF;
        if(flags)
            *flags = packed >> 4;
        return true;
    }

    bool Engine::decode(Address address, Decoded & decoded) const
    {
        decoded = Decoded();
        if(!InRange(address))
            return false;

        const size_t offset = size_t(address - mBase);
        uint8_t packed = mDecode[offset];
        if(packed == kInvalid)
            return false;

        size_t available = std::min<size_t>(MAX_DISASM_BUFFER, mSize - offset);
        if(!mAllExecutable)
        {
            for(const auto & range : mRanges)
            {
                if(range.executable && address >= range.start && address < range.end)
                {
                    available = std::min<size_t>(available, size_t(range.end - address));
                    break;
                }
            }
        }
        if(available == 0)
            return false;

        // Always decode here: the caller needs operands for branch targets and
        // for the idiom detectors. The byte cache only avoids classifying the
        // same instruction twice.
        if(!mZydis.Decode(address, mData + offset, available))
        {
            if(packed == 0)
                mDecode[offset] = kInvalid;
            return false;
        }
        const uint8_t length = mZydis.Size();
        if(length == 0 || length > 15)
        {
            if(packed == 0)
                mDecode[offset] = kInvalid;
            return false;
        }

        if(packed == 0 || (packed & 0xF) != length)
        {
            uint8_t flags = 0;
            if(mZydis.IsCall())
                flags = InsnCall;
            else if(mZydis.IsJump() || mZydis.IsLoop())
            {
                if(mZydis.IsBranchType(Zydis::BTCondJmpSem))
                    flags = InsnCond;
                else
                    flags = InsnJump;
            }
            else if(mZydis.IsRet() ||
                    mZydis.IsBranchType(Zydis::BTInt | Zydis::BTInt3 | Zydis::BTIret | Zydis::BTSysret | Zydis::BTRsm | Zydis::BTXabort))
            {
                flags = InsnTerm;
            }
            else
            {
                switch(mZydis.GetId())
                {
                case ZYDIS_MNEMONIC_HLT:
                case ZYDIS_MNEMONIC_UD2:
                    flags = InsnTerm;
                    break;
                default:
                    break;
                }
            }
            mDecode[offset] = uint8_t(length | (flags << 4));
            packed = mDecode[offset];
        }

        decoded.length = packed & 0xF;
        decoded.flags = packed >> 4;

        if(decoded.flags & (InsnCall | InsnJump | InsnCond))
        {
            if(mZydis.OpCount() > 0 && mZydis[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                decoded.target = Address(mZydis[0].imm.value.u);
                decoded.hasTarget = true;
            }
            else
            {
                decoded.indirect = true;
            }
        }
        decoded.repeat = mZydis.IsRepeated();
        return true;
    }

    void Engine::collectReferences(Address address, const Decoded & decoded)
    {
        const auto count = mZydis.OpCount();
        for(uint8_t i = 0; i < count; i++)
        {
            const auto & op = mZydis[i];
            if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                if(decoded.flags & (InsnCall | InsnJump | InsnCond))
                    continue;
                const auto value = Address(op.imm.value.u);
                if(InRange(value))
                    mDataRefs.push_back(value);
            }
            else if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                if(op.mem.base == ZYDIS_REGISTER_RIP)
                {
                    const auto value = Address(op.mem.disp.value) + address + decoded.length;
                    if(InRange(value))
                        mDataRefs.push_back(value);
                }
            }
        }
    }

    void Engine::collectPointerAnchors(std::vector<Address>& anchors)
    {
        mResult.stats.weakAnchors = 0;
        if(!mOptions.scanDataPointers || mAllExecutable)
            return;
        size_t added = 0;
        for(const auto & range : mRanges)
        {
            if(range.executable || range.end <= range.start)
                continue;
            for(Address address = (range.start + 7) & ~Address(7);
                address + sizeof(uint64_t) <= range.end && added < mOptions.maxPointerAnchors;
                address += sizeof(uint64_t))
            {
                if(!InRange(address))
                    continue;
                uint64_t value = 0;
                memcpy(&value, mData + (address - mBase), sizeof(value));
                if(value == 0)
                    continue;
                const auto target = Address(value);
                if(!InRange(target) || !IsExecutable(target))
                    continue;
                anchors.push_back(target);
                added++;
            }
        }
        mResult.stats.weakAnchors = added;
    }

    // Switch tables reached through a register:
    //   movsxd rax, dword ptr [table + rcx*4]
    //   add rax, tableBase
    //   jmp rax
    // (also the zero-extending mov form, the qword absolute form
    // mov rax, [table+rcx*8], and mov rax, [rip+ptr]; jmp rax). The scan
    // walks the contiguous instruction chain that ends at the jump. When
    // the base register is not a chain-local constant (kernelbase passes the
    // module base in a register: mov ecx,[rbx+rax*4+tableRva]; add rcx,rbx;
    // jmp rcx) the plausible base values are hypothesized. Table entries
    // are accepted only as a run of at least two consecutive entries
    // landing on decodable executable instructions under exactly one
    // consistent interpretation, which keeps coincidental data from
    // becoming fake anchors.
    void Engine::resolveRegisterJumpTargets(Address address, std::vector<Address> & targets)
    {
        if(mReachable.empty() || mZydis.OpCount() == 0)
            return;
        const auto & jmpOp = mZydis[0];
        if(jmpOp.type != ZYDIS_OPERAND_TYPE_REGISTER)
            return;
        const ZydisRegister jumpReg = largestRegister(jmpOp.reg.value);
        if(jumpReg == ZYDIS_REGISTER_NONE || jumpReg == ZYDIS_REGISTER_RSP ||
           jumpReg == ZYDIS_REGISTER_RIP || jumpReg == ZYDIS_REGISTER_RBP)
            return;

        auto readBytes = [this](Address where, void* dest, size_t size) -> bool
        {
            if(!InRange(where) || (where - mBase) + size > mSize)
                return false;
            memcpy(dest, mData + (where - mBase), size);
            return true;
        };
        auto addTarget = [this, &targets](Address target)
        {
            if(InRange(target) && IsExecutable(target))
            {
                targets.push_back(target);
                mResult.stats.jumpTableTargets++;
            }
        };

        // Contiguous chain ending at the jump, newest first. The jump
        // instruction itself is already in mReachable and is skipped.
        std::vector<Address> chain;
        Address expectedEnd = address;
        for(size_t i = mReachable.size(); i-- > 0 && chain.size() < 16;)
        {
            const auto & insn = mReachable[i];
            if(insn.address == address)
                continue;
            if(insn.address + insn.length != expectedEnd)
                break;
            chain.push_back(insn.address);
            expectedEnd = insn.address;
        }
        if(chain.empty())
            return;

        // Note: mem fields are passed by value because decode() inside the
        // scan below overwrites the shared Zydis operand buffer.
        // Constant value of a register defined earlier in the chain
        // (lea reg,[rip+d] / mov reg,imm), used for the table base register
        // and for the base adjustment register.
        auto resolveRegConst = [this, &chain](size_t fromIndex, ZydisRegister reg, Address & value) -> bool
        {
            for(size_t b = fromIndex + 1; b < chain.size(); b++)
            {
                Decoded decoded;
                if(!decode(chain[b], decoded) || mZydis.OpCount() < 2)
                    continue;
                const auto & dst = mZydis[0];
                if(dst.type != ZYDIS_OPERAND_TYPE_REGISTER || largestRegister(dst.reg.value) != reg)
                    continue;
                const auto & src = mZydis[1];
                if(mZydis.GetId() == ZYDIS_MNEMONIC_LEA && src.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   src.mem.base == ZYDIS_REGISTER_RIP && src.mem.index == ZYDIS_REGISTER_NONE)
                {
                    value = Address(src.mem.disp.value) + chain[b] + decoded.length;
                    return true;
                }
                if(mZydis.GetId() == ZYDIS_MNEMONIC_MOV && src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                {
                    value = Address(src.imm.value.u);
                    return true;
                }
                return false; // first writer decides
            }
            return false;
        };

        // Interpretations of the table address. When the base register is
        // not a chain-local constant (the common kernelbase idiom passes the
        // module base in a register: mov ecx,[rbx+rax*4+tableRva];
        // add rcx,rbx; jmp rcx) it is hypothesized instead and the
        // acceptance rules below require one consistent interpretation.
        struct TableHypothesis { Address table; Address base; bool guessed; };
        std::vector<TableHypothesis> hypotheses;
        uint8_t entrySize = 0; // 4 = int32 offsets, 8 = absolute pointers
        ZydisRegister loadBaseReg = ZYDIS_REGISTER_NONE;
        // The base added to the loaded offset (add reg,imm/reg between the
        // load and the jump) pins down the entry interpretation: MSVC adds
        // the table address itself. Without it the interpretation must be
        // unambiguous, otherwise coincidental executable addresses in .text
        // produce fake anchors that land inside real instructions.
        bool addBaseKnown = false;
        Address addBase = 0;
        ZydisRegister addSrcReg = ZYDIS_REGISTER_NONE;
        for(size_t c = 0; c < chain.size() && hypotheses.empty(); c++)
        {
            Decoded decoded;
            if(!decode(chain[c], decoded))
                return;
            if(mZydis.OpCount() < 2)
                continue;
            const auto & dst = mZydis[0];
            const auto & src = mZydis[1];
            if(dst.type != ZYDIS_OPERAND_TYPE_REGISTER || largestRegister(dst.reg.value) != jumpReg)
                continue;

            const auto id = mZydis.GetId();
            const bool isLoad = id == ZYDIS_MNEMONIC_MOVSXD || id == ZYDIS_MNEMONIC_MOV ||
                                id == ZYDIS_MNEMONIC_MOVZX || id == ZYDIS_MNEMONIC_MOVSX;
            if(isLoad && src.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                const auto & mem = src.mem;
                if(mem.index != ZYDIS_REGISTER_NONE && mem.base != ZYDIS_REGISTER_RIP &&
                   ((mem.scale == 4 && src.size == 32) || (mem.scale == 8 && src.size == 64)))
                {
                    entrySize = mem.scale == 4 ? 4 : 8;
                    loadBaseReg = largestRegister(mem.base);
                    const int64_t disp = mem.disp.value;
                    if(mem.base == ZYDIS_REGISTER_NONE)
                    {
                        hypotheses.push_back({ Address(disp), 0, false });
                    }
                    else
                    {
                        Address constBase = 0;
                        if(resolveRegConst(c, loadBaseReg, constBase))
                            hypotheses.push_back({ constBase + Address(disp), constBase, false });
                        else
                        {
                            hypotheses.push_back({ mBase + Address(disp), mBase, true });
                            hypotheses.push_back({ Address(disp), 0, true });
                        }
                    }
                    break;
                }
                if(mem.index == ZYDIS_REGISTER_NONE && mem.base == ZYDIS_REGISTER_RIP && src.size == 64)
                {
                    // mov reg, [rip+ptr]; jmp reg: one absolute pointer.
                    const Address slot = Address(mem.disp.value) + chain[c] + decoded.length;
                    uint64_t pointer = 0;
                    if(readBytes(slot, &pointer, sizeof(pointer)))
                        addTarget(Address(pointer));
                    return;
                }
                return; // defines the jump register some other way
            }
            // Between the load and the jump only the base adjustment is
            // expected (add reg,imm/reg or lea reg,[reg+...]); any other
            // definition of the jump register breaks the pattern.
            if(id == ZYDIS_MNEMONIC_ADD)
            {
                if(!addBaseKnown && src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                {
                    addBase = Address(src.imm.value.u);
                    addBaseKnown = true;
                }
                else if(!addBaseKnown && src.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    addSrcReg = largestRegister(src.reg.value);
                    Address value = 0;
                    if(resolveRegConst(c, addSrcReg, value))
                    {
                        addBase = value;
                        addBaseKnown = true;
                    }
                }
                continue;
            }
            if(id == ZYDIS_MNEMONIC_LEA && src.type == ZYDIS_OPERAND_TYPE_MEMORY)
                continue;
            return;
        }
        if(hypotheses.empty())
            return;

        if(entrySize == 4)
        {
            struct Candidate { Address table; Address base; size_t streak; };
            std::vector<Candidate> candidates;
            for(const auto & hyp : hypotheses)
            {
                Address bases[4];
                size_t baseCount = 0;
                auto pushBase = [&bases, &baseCount](Address b)
                {
                    for(size_t i = 0; i < baseCount; i++)
                        if(bases[i] == b)
                            return;
                    bases[baseCount++] = b;
                };
                if(addBaseKnown)
                {
                    pushBase(addBase);
                }
                else if(hyp.guessed && addSrcReg != ZYDIS_REGISTER_NONE && addSrcReg == loadBaseReg)
                {
                    // add reg, baseReg: by construction the targets are
                    // hyp.base + entry for the hypothesized base register.
                    pushBase(hyp.base);
                }
                else
                {
                    pushBase(hyp.table);
                    pushBase(mBase);
                    pushBase(0);
                    if(hyp.guessed)
                        pushBase(hyp.base);
                }
                for(size_t bi = 0; bi < baseCount; bi++)
                {
                    const Address entryBase = bases[bi];
                    size_t streak = 0;
                    for(Address entry = hyp.table; streak < mOptions.maxJumpTableEntries; entry += 4, streak++)
                    {
                        int32_t value = 0;
                        if(!readBytes(entry, &value, sizeof(value)))
                            break;
                        const Address target = entryBase + Address(int64_t(value));
                        if(!InRange(target) || !IsExecutable(target))
                            break;
                        Decoded targetDecoded;
                        if(!decode(target, targetDecoded))
                            break;
                    }
                    if(streak >= 2)
                        candidates.push_back({ hyp.table, entryBase, streak });
                }
            }
            if(candidates.size() != 1)
                return;
            const auto & chosen = candidates[0];
            for(size_t i = 0; i < chosen.streak; i++)
            {
                int32_t value = 0;
                if(!readBytes(chosen.table + Address(i * 4), &value, sizeof(value)))
                    break;
                addTarget(chosen.base + Address(int64_t(value)));
            }
            return;
        }

        // Absolute qword entries: accept only when exactly one hypothesis
        // yields a run of at least two decodable targets.
        std::vector<Address> collected;
        size_t goodHypotheses = 0;
        for(const auto & hyp : hypotheses)
        {
            std::vector<Address> current;
            for(Address entry = hyp.table; current.size() < mOptions.maxJumpTableEntries; entry += 8)
            {
                uint64_t value = 0;
                if(!readBytes(entry, &value, sizeof(value)) || value == 0)
                    break;
                const auto target = Address(value);
                if(!InRange(target) || !IsExecutable(target))
                    break;
                Decoded targetDecoded;
                if(!decode(target, targetDecoded))
                    break;
                current.push_back(target);
            }
            if(current.size() >= 2)
            {
                goodHypotheses++;
                collected = current;
            }
        }
        if(goodHypotheses != 1)
            return;
        for(auto target : collected)
            addTarget(target);
    }

    void Engine::resolveJumpTargets(Address address, const Decoded & decoded, std::vector<Address>& targets)
    {
        if(!mOptions.followJumpTables || !decoded.indirect || mZydis.OpCount() == 0)
            return;
        const auto & op = mZydis[0];
        if(op.type == ZYDIS_OPERAND_TYPE_REGISTER)
        {
            resolveRegisterJumpTargets(address, targets);
            return;
        }
        if(op.type != ZYDIS_OPERAND_TYPE_MEMORY)
            return;

        auto readQword = [this](Address where, uint64_t & value) -> bool
        {
            if(!InRange(where) || (where - mBase) + sizeof(value) > mSize)
                return false;
            memcpy(&value, mData + (where - mBase), sizeof(value));
            return true;
        };
        auto addTarget = [this, &targets](Address target)
        {
            if(InRange(target) && IsExecutable(target))
            {
                targets.push_back(target);
                mResult.stats.jumpTableTargets++;
            }
        };

        if(op.mem.base == ZYDIS_REGISTER_RIP)
        {
            const auto table = Address(op.mem.disp.value) + address + decoded.length;
            uint64_t pointer = 0;
            if(readQword(table, pointer))
                addTarget(Address(pointer));
            return;
        }

        if(op.mem.base != ZYDIS_REGISTER_NONE || op.mem.index == ZYDIS_REGISTER_NONE)
            return;
        const auto table = Address(op.mem.disp.value);
        if(!InRange(table))
            return;

        if(op.mem.scale == 8)
        {
            size_t count = 0;
            for(Address entry = table; count < mOptions.maxJumpTableEntries; entry += 8, count++)
            {
                uint64_t value = 0;
                if(!readQword(entry, value))
                    break;
                if(value == 0)
                    break;
                const auto target = Address(value);
                if(!InRange(target) || !IsExecutable(target))
                    break;
                addTarget(target);
            }
        }
        else if(op.mem.scale == 4)
        {
            // 32-bit relative/RVA switch tables (obfuscated code and some PGO builds).
            size_t count = 0;
            for(Address entry = table; count < mOptions.maxJumpTableEntries; entry += 4, count++)
            {
                if(!InRange(entry) || (entry - mBase) + 4 > mSize)
                    break;
                int32_t value = 0;
                memcpy(&value, mData + (entry - mBase), sizeof(value));
                Address target = 0;
                if(value >= 0)
                    target = mBase + Address(uint32_t(value));
                else
                    target = entry + Address(int64_t(value));
                if(!InRange(target) || !IsExecutable(target))
                    break;
                addTarget(target);
            }
        }
    }

    bool Engine::anchorAllowed(Address address) const
    {
        return InRange(address) && IsExecutable(address);
    }

    bool Engine::isPacked(Address address) const
    {
        if(mAllExecutable)
            return false;
        for(const auto & range : mRanges)
            if(range.executable && range.packed && address >= range.start && address < range.end)
                return true;
        return false;
    }

    bool Engine::isBlockStart(Address address) const
    {
        return std::binary_search(mBlockStarts.begin(), mBlockStarts.end(), address);
    }

    void Engine::traverse(std::vector<Address> anchors)
    {
        std::sort(anchors.begin(), anchors.end());
        anchors.erase(std::unique(anchors.begin(), anchors.end()), anchors.end());
        mResult.stats.anchors = anchors.size();

        anchors.push_back(mBase); // the image base itself is a weak anchor
        collectPointerAnchors(anchors);
        std::sort(anchors.begin(), anchors.end());
        anchors.erase(std::unique(anchors.begin(), anchors.end()), anchors.end());

        std::deque<Address> work(anchors.begin(), anchors.end());
        mResult.stats.anchors = anchors.size();
        while(true)
        {
        while(!work.empty())
        {
            const Address seed = work.front();
            work.pop_front();
            if(!anchorAllowed(seed) || isStart(seed))
                continue;

            Address address = seed;
            bool recordedEntry = false;
            // "push imm; ret" transfers control to the pushed immediate;
            // remember an immediately preceding push so the ret can enqueue
            // its target (the obfuscation detector reports the idiom, the
            // walk itself must also follow it or the target block looks dead).
            Address pendingPushTarget = 0;
            bool hasPendingPush = false;
            while(true)
            {
                if(!anchorAllowed(address) || isStart(address))
                    break;

                const size_t offset = size_t(address - mBase);
                if(mCover[offset] == CoverReachable)
                {
                    // The seed points inside an already decoded instruction.
                    Address owner = address;
                    for(size_t back = 1; back <= 15 && address >= mBase + back; back++)
                    {
                        if(isStart(address - back))
                        {
                            owner = address - back;
                            break;
                        }
                    }
                    Decoded ownerDecoded;
                    if(decode(owner, ownerDecoded))
                    {
                        addFinding(address, FindingType::OverlappingInstruction,
                                   "target points into the instruction at " + hexAddress(owner));
                        addRegion(owner, owner + ownerDecoded.length, RegionKind::Overlap, 0.0, 1,
                                  "overlapping instruction");
                    }
                    mResult.stats.overlapSeeds++;
                    break;
                }

                Decoded decoded;
                if(!decode(address, decoded) || !decoded.valid())
                    break;

                // Never let a new instruction overlap an existing instruction start.
                bool overlapsStart = false;
                for(uint8_t i = 1; i < decoded.length; i++)
                {
                    if(isStart(address + i))
                    {
                        overlapsStart = true;
                        addFinding(address + i, FindingType::OverlappingInstruction,
                                   "instruction at " + hexAddress(address) + " overlaps it");
                        break;
                    }
                }
                if(overlapsStart)
                    break;

                markStart(address);
                markCover(address, decoded.length, CoverReachable);
                mResult.stats.reachableInstructions++;
                mResult.stats.reachableBytes += decoded.length;
                if(!recordedEntry)
                {
                    recordedEntry = true;
                    mResult.functionEntries.push_back(address);
                    mBlockStarts.push_back(address);
                }

                mReachable.push_back({ address, decoded.target, decoded.length, decoded.flags, decoded.hasTarget });
                collectReferences(address, decoded);

                {
                    const bool isPushImm = mZydis.GetId() == ZYDIS_MNEMONIC_PUSH && mZydis.OpCount() >= 1 &&
                                           mZydis[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
                    if((decoded.flags & InsnTerm) && mZydis.IsRet() && hasPendingPush &&
                       anchorAllowed(pendingPushTarget))
                        work.push_back(pendingPushTarget);
                    hasPendingPush = isPushImm;
                    if(isPushImm)
                        pendingPushTarget = Address(mZydis[0].imm.value.u);
                }
                if(decoded.hasTarget)
                    mTargets.push_back(decoded.target);

                const Address next = address + decoded.length;
                if(decoded.flags & InsnCall)
                {
                    if(decoded.hasTarget && anchorAllowed(decoded.target))
                        work.push_back(decoded.target);
                    address = next;
                    continue;
                }
                if(decoded.flags & InsnCond)
                {
                    if(decoded.hasTarget && anchorAllowed(decoded.target))
                        work.push_back(decoded.target);
                    if(anchorAllowed(next))
                    {
                        // The fall-through of a conditional branch starts a new
                        // basic block even when it is reached linearly.
                        mBlockStarts.push_back(next);
                        work.push_back(next);
                    }
                    break;
                }
                if(decoded.flags & InsnJump)
                {
                    if(decoded.hasTarget)
                    {
                        if(anchorAllowed(decoded.target))
                            work.push_back(decoded.target);
                    }
                    else if(decoded.indirect)
                    {
                        std::vector<Address> targets;
                        resolveJumpTargets(address, decoded, targets);
                        for(auto target : targets)
                        {
                            mTargets.push_back(target);
                            work.push_back(target);
                        }
                    }
                    break;
                }
                if(decoded.flags & InsnTerm)
                    break;
                address = next;
            }
        }

        // Second phase (fixpoint): code references collected during the
        // walk (lea/mov immediates materializing function addresses) that
        // point into executable ranges are weak anchors. Their targets are
        // often small helpers stored into registration tables on the stack
        // or in data; without this pass they are misclassified as dead.
        if(!mOptions.followCodeRefs)
            break;
        std::vector<Address> candidates;
        for(const auto reference : mDataRefs)
            if(anchorAllowed(reference) && !isStart(reference))
                candidates.push_back(reference);
        std::sort(candidates.begin(), candidates.end());
        candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());
        mResult.stats.weakAnchors += candidates.size();
        for(const auto reference : candidates)
            work.push_back(reference);
        if(work.empty())
            break;
        }

        mBlockStarts.insert(mBlockStarts.end(), mTargets.begin(), mTargets.end());
        std::sort(mBlockStarts.begin(), mBlockStarts.end());
        mBlockStarts.erase(std::unique(mBlockStarts.begin(), mBlockStarts.end()), mBlockStarts.end());
    }

    void Engine::detectJunkOverJumps()
    {
        auto sortedTargets = mTargets;
        std::sort(sortedTargets.begin(), sortedTargets.end());
        sortedTargets.erase(std::unique(sortedTargets.begin(), sortedTargets.end()), sortedTargets.end());
        auto sortedRefs = mDataRefs;
        std::sort(sortedRefs.begin(), sortedRefs.end());
        sortedRefs.erase(std::unique(sortedRefs.begin(), sortedRefs.end()), sortedRefs.end());

        auto intersects = [](const std::vector<Address> & values, Address start, Address end)
        {
            auto it = std::lower_bound(values.begin(), values.end(), start);
            return it != values.end() && *it < end;
        };

        for(const auto & instruction : mReachable)
        {
            if(!(instruction.flags & InsnJump) || !instruction.hasTarget)
                continue;
            const Address gapStart = instruction.address + instruction.length;
            const Address gapEnd = instruction.target;
            if(gapEnd <= gapStart)
                continue;
            const size_t gapSize = size_t(gapEnd - gapStart);
            if(gapSize <= 2 || gapSize > mOptions.maxJunkRun)
                continue;
            if(!InRange(gapStart) || !InRange(gapEnd - 1))
                continue;

            bool blocked = false;
            for(Address address = gapStart; address < gapEnd && !blocked; address++)
            {
                if(!IsExecutable(address) || mCover[size_t(address - mBase)] != CoverNone)
                    blocked = true;
            }
            if(blocked)
                continue;
            if(intersects(sortedTargets, gapStart, gapEnd) || intersects(sortedRefs, gapStart, gapEnd))
                continue;

            // The skipped bytes must decode cleanly and must not be pure padding.
            Address cursor = gapStart;
            size_t instructions = 0;
            size_t fillers = 0;
            bool controlFlow = false;
            bool valid = true;
            while(cursor < gapEnd)
            {
                Decoded decoded;
                if(!decode(cursor, decoded) || cursor + decoded.length > gapEnd)
                {
                    valid = false;
                    break;
                }
                instructions++;
                if(mZydis.IsFilling())
                    fillers++;
                if(decoded.flags & (InsnCall | InsnJump | InsnCond | InsnTerm))
                    controlFlow = true;
                cursor += decoded.length;
            }
            if(!valid || instructions < 2 || fillers == instructions || controlFlow)
                continue;

            markCover(gapStart, gapSize, CoverJunk);
            addRegion(gapStart, gapEnd, RegionKind::Junk, 0.9, uint32_t(instructions),
                      "bytes skipped by the jump at " + hexAddress(instruction.address));
            addFinding(instruction.address, FindingType::JumpOverJunk,
                       "unconditional jump skips " + std::to_string(gapSize) + " byte(s)");
        }
    }

    bool Engine::evaluateIsland(Address start, IslandInfo & island) const
    {
        island = IslandInfo();
        if(!IsExecutable(start) || isPacked(start))
            return false;

        Address address = start;
        size_t instructions = 0;
        size_t fillers = 0;
        bool finalRet = false;
        bool sawLeave = false;
        bool sawPopFrame = false;
        bool sawAddRsp = false;

        while(instructions < mOptions.maxDeadIslandInstructions)
        {
            if(!InRange(address) || !IsExecutable(address))
                break;
            const size_t offset = size_t(address - mBase);
            if(mCover[offset] != CoverNone)
                return false; // flows into already classified bytes: no clear boundary

            Decoded decoded;
            if(!decode(address, decoded) || !decoded.valid())
                break;

            bool crossesStart = false;
            for(uint8_t i = 1; i < decoded.length; i++)
            {
                if(isStart(address + i))
                {
                    crossesStart = true;
                    break;
                }
            }
            if(crossesStart)
                break;

            instructions++;
            if(instructions <= 3)
            {
                if(isPushFrameRegister(mZydis) || isMovRbpRsp(mZydis) || isSubRspImm(mZydis) || isEndbr(mZydis))
                    island.hasPrologue = true;
            }
            if(mZydis.IsFilling())
                fillers++;
            if(mZydis.IsUnusual())
                island.hasUnusual = true;

            const auto id = mZydis.GetId();
            if(id == ZYDIS_MNEMONIC_LEAVE)
                sawLeave = true;
            if(isPopFrameRegister(mZydis))
                sawPopFrame = true;
            if(isAddRspImm(mZydis))
                sawAddRsp = true;

            if(decoded.flags & InsnCall)
            {
                island.hasCall = true;
                if(decoded.hasTarget && InRange(decoded.target) && IsExecutable(decoded.target))
                    island.hasReference = true;
            }

            // References to other in-image data are a strong "this is code" hint.
            const auto opCount = mZydis.OpCount();
            for(uint8_t i = 0; i < opCount && !island.hasReference; i++)
            {
                const auto & op = mZydis[i];
                if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                {
                    if(!(decoded.flags & (InsnCall | InsnJump | InsnCond)) && InRange(Address(op.imm.value.u)))
                        island.hasReference = true;
                }
                else if(op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP)
                {
                    const auto reference = Address(op.mem.disp.value) + address + decoded.length;
                    if(InRange(reference))
                        island.hasReference = true;
                }
            }

            address += decoded.length;
            if(decoded.flags & InsnTerm)
            {
                finalRet = id == ZYDIS_MNEMONIC_RET;
                island.hasTerminator = true;
                break;
            }
            if(decoded.flags & InsnJump)
            {
                island.hasTerminator = true;
                break;
            }
        }

        if(instructions == 0)
            return false;

        island.end = address;
        island.instructionCount = uint32_t(instructions);
        island.fillingRatio = double(fillers) / double(instructions);
        if(island.hasTerminator && island.fillingRatio >= 0.8)
            return false; // padding run, not code
        if(!island.hasTerminator)
            return true; // no closed island, but the walk is still useful for skipping

        if(finalRet && (sawLeave || sawPopFrame || sawAddRsp))
            island.hasEpilogue = true;

        island.startsAtRangeBoundary = start == mBase;
        for(const auto & range : mRanges)
            if(range.executable && start == range.start)
                island.startsAtRangeBoundary = true;
        island.aligned = (start & 0xF) == 0;

        if(!InRange(island.end) || !IsExecutable(island.end))
        {
            island.endsAtBoundary = true;
        }
        else
        {
            const size_t endOffset = size_t(island.end - mBase);
            if(mCover[endOffset] == CoverNone)
            {
                Decoded next;
                if(!decode(island.end, next) || mZydis.IsFilling())
                    island.endsAtBoundary = true;
            }
        }
        return true;
    }

    double Engine::scoreIsland(const IslandInfo & island) const
    {
        double score = 0.0;
        if(island.hasTerminator)
            score += 0.25;
        if(island.hasPrologue)
            score += 0.20;
        if(island.hasEpilogue)
            score += 0.10;
        if(island.instructionCount >= 3)
            score += 0.10;
        else if(island.instructionCount == 2)
            score += 0.05;
        if(island.startsAtRangeBoundary)
            score += 0.15;
        else if(island.aligned)
            score += 0.10;
        if(island.endsAtBoundary)
            score += 0.10;
        if(island.hasReference)
            score += 0.10;
        if(island.hasCall)
            score += 0.05;
        if(island.hasUnusual)
            score -= 0.25;
        if(island.fillingRatio > 0.4)
            score -= 0.20;
        return std::max(0.0, std::min(1.0, score));
    }

    void Engine::scanDeadCode()
    {
        auto appendReason = [](std::string & reason, const char* text)
        {
            if(!reason.empty())
                reason += ", ";
            reason += text;
        };

        auto scan = [this, &appendReason](Address begin, Address end)
        {
            for(Address address = begin; address < end;)
            {
                if(!InRange(address))
                    break;
                const size_t offset = size_t(address - mBase);
                if(mCover[offset] != CoverNone)
                {
                    address++;
                    continue;
                }
                Decoded decoded;
                if(!decode(address, decoded))
                {
                    address++;
                    continue;
                }

                IslandInfo island;
                if(!evaluateIsland(address, island))
                {
                    address++;
                    continue;
                }

                if(!island.hasTerminator)
                {
                    // Open-ended run without a terminator: usually data or
                    // padding. Skip it in one go only when it is long enough to
                    // be a run of data; otherwise allow a re-aligned start.
                    const size_t size = size_t(island.end - address);
                    if(size > 0 && (island.instructionCount >= 4 || island.fillingRatio >= 0.5))
                    {
                        markCover(address, size, CoverScanned);
                        address = island.end;
                    }
                    else
                        address++;
                    continue;
                }

                const double score = scoreIsland(island);
                if(score >= mOptions.deadCodeThreshold)
                {
                    std::string reason;
                    if(island.hasPrologue)
                        appendReason(reason, "prologue");
                    if(island.hasEpilogue)
                        appendReason(reason, "epilogue");
                    if(island.startsAtRangeBoundary)
                        appendReason(reason, "section start");
                    else if(island.aligned)
                        appendReason(reason, "aligned");
                    if(island.endsAtBoundary)
                        appendReason(reason, "bounded");
                    if(island.hasReference)
                        appendReason(reason, "in-image references");
                    if(island.hasCall)
                        appendReason(reason, "calls");
                    if(island.hasUnusual)
                        appendReason(reason, "unusual instructions");

                    markCover(address, size_t(island.end - address), CoverDead);
                    addRegion(address, island.end, RegionKind::DeadCode, score, island.instructionCount, reason);
                }
                else
                {
                    markCover(address, size_t(island.end - address), CoverScanned);
                }
                address = island.end;
            }
        };

        if(mAllExecutable)
        {
            scan(mBase, mBase + mSize);
        }
        else
        {
            for(const auto & range : mRanges)
                if(range.executable && !range.packed)
                    scan(std::max(range.start, mBase), std::min(range.end, mBase + mSize));
        }
    }

    void Engine::detectObfuscation()
    {
        if(mReachable.empty())
            return;
        std::sort(mReachable.begin(), mReachable.end(), [](const ReachableInstruction & a, const ReachableInstruction & b)
        {
            return a.address < b.address;
        });

        // ---- call $+5; pop reg --------------------------------------------
        for(size_t i = 0; i + 1 < mReachable.size(); i++)
        {
            const auto & first = mReachable[i];
            const auto & second = mReachable[i + 1];
            if(second.address != first.address + first.length)
                continue;
            if((first.flags & InsnCall) && first.hasTarget && first.target == second.address)
            {
                Decoded decoded;
                if(decode(second.address, decoded) && mZydis.GetId() == ZYDIS_MNEMONIC_POP)
                    addFinding(first.address, FindingType::CallPopGetPc, "call/pop obtains the instruction pointer");
            }
            if((first.flags & InsnCall) == 0)
            {
                Decoded decodedFirst;
                if(decode(first.address, decodedFirst) && mZydis.GetId() == ZYDIS_MNEMONIC_PUSH)
                {
                    Decoded decodedSecond;
                    if(decode(second.address, decodedSecond) && mZydis.GetId() == ZYDIS_MNEMONIC_RET)
                        addFinding(first.address, FindingType::PushRet, "push/ret transfers control through the stack");
                }
            }
        }

        // ---- useless identity instructions and trivial jumps -------------
        // Morphing passes sprinkle identity operations (mov reg,reg,
        // lea reg,[reg], add reg,0, push/pop of one register, jumps to the
        // very next instruction) that compilers essentially never emit.
        // The hotpatch filler "mov edi, edi" is deliberately excluded.
        for(size_t i = 0; i < mReachable.size(); i++)
        {
            const auto & insn = mReachable[i];
            Decoded decoded;
            if(!decode(insn.address, decoded))
                continue;
            const auto id = mZydis.GetId();
            const auto opCount = mZydis.OpCount();

            if(insn.hasTarget && (insn.flags & (InsnJump | InsnCond)) &&
               insn.target == insn.address + insn.length)
            {
                addFinding(insn.address, FindingType::JumpToNext,
                           (insn.flags & InsnCond) ? "conditional jump to the following instruction"
                                                   : "unconditional jump to the following instruction");
                continue;
            }

            const char* useless = nullptr;
            ZydisRegister pushRegister = ZYDIS_REGISTER_NONE;
            if(opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   dst.reg.value == src.reg.value)
                {
                    // A 32-bit "mov eax, eax" is NOT an identity in 64-bit
                    // code: it zero-extends into rax, and optimizing
                    // compilers emit it deliberately before a 64-bit use
                    // (thousands of hits on real images). 8/16-bit forms
                    // leave the upper bits untouched and stay flag-worthy,
                    // as do 64-bit forms.
                    bool identityMove = (id == ZYDIS_MNEMONIC_MOV && dst.size != 32) ||
                                        id == ZYDIS_MNEMONIC_XCHG ||
                                        id == ZYDIS_MNEMONIC_MOVZX || id == ZYDIS_MNEMONIC_MOVSX ||
                                        id == ZYDIS_MNEMONIC_MOVSXD;
                    if(!identityMove)
                    {
                        if(const char* name = ZydisMnemonicGetString(id))
                            identityMove = name[0] == 'c' && name[1] == 'm' && name[2] == 'o' && name[3] == 'v';
                    }
                    if(identityMove && !(id == ZYDIS_MNEMONIC_MOV && dst.reg.value == ZYDIS_REGISTER_EDI))
                        useless = "register copied onto itself";
                }
                else if(id == ZYDIS_MNEMONIC_LEA && dst.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        src.type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    const bool identityBase = src.mem.index == ZYDIS_REGISTER_NONE &&
                                              src.mem.base == dst.reg.value && src.mem.disp.value == 0;
                    const bool identityIndex = src.mem.base == ZYDIS_REGISTER_NONE &&
                                               src.mem.index == dst.reg.value && src.mem.scale == 1 &&
                                               src.mem.disp.value == 0;
                    if(identityBase || identityIndex)
                        useless = "lea reg, [reg] is the identity";
                }
                else if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                {
                    const uint64_t mask = maskForBits(dst.size);
                    const uint64_t imm = src.imm.value.u & mask;
                    switch(id)
                    {
                    case ZYDIS_MNEMONIC_ADD:
                    case ZYDIS_MNEMONIC_SUB:
                    case ZYDIS_MNEMONIC_OR:
                    case ZYDIS_MNEMONIC_XOR:
                    case ZYDIS_MNEMONIC_SHL:
                    case ZYDIS_MNEMONIC_SHR:
                    case ZYDIS_MNEMONIC_SAR:
                    case ZYDIS_MNEMONIC_ROL:
                    case ZYDIS_MNEMONIC_ROR:
                    case ZYDIS_MNEMONIC_RCL:
                    case ZYDIS_MNEMONIC_RCR:
                        if(imm == 0)
                            useless = "identity arithmetic with zero";
                        break;
                    case ZYDIS_MNEMONIC_AND:
                        if(imm == mask)
                            useless = "and reg, -1 is the identity";
                        break;
                    default:
                        break;
                    }
                }
            }
            if(id == ZYDIS_MNEMONIC_PUSH && opCount >= 1 && mZydis[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
                pushRegister = mZydis[0].reg.value;
            if(useless)
                addFinding(insn.address, FindingType::UselessInstruction, useless);

            if(pushRegister != ZYDIS_REGISTER_NONE && i + 1 < mReachable.size())
            {
                const auto & next = mReachable[i + 1];
                if(next.address == insn.address + insn.length)
                {
                    Decoded nextDecoded;
                    if(decode(next.address, nextDecoded) && mZydis.GetId() == ZYDIS_MNEMONIC_POP &&
                       mZydis.OpCount() >= 1 && mZydis[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       mZydis[0].reg.value == pushRegister)
                        addFinding(insn.address, FindingType::UselessInstruction,
                                   "push/pop of the same register cancels out");
                }
            }
        }

        // ---- dead stores ---------------------------------------------------
        struct WriteState
        {
            Address address = 0;
            bool tracked = false;
            bool read = false;
            bool reportable = false; // the write is a simple explicit definition
        };
        std::vector<WriteState> writeState(ZYDIS_REGISTER_MAX_VALUE + 1);
        std::vector<ZydisRegister> touched;
        auto resetWrites = [&]()
        {
            for(auto reg : touched)
                writeState[reg] = WriteState();
            touched.clear();
        };

        std::vector<RegAccess> accesses;
        Address previousEnd = 0;
        bool previousFlow = false;
        for(const auto & instruction : mReachable)
        {
            if(instruction.address != previousEnd || previousFlow || isBlockStart(instruction.address))
                resetWrites();

            Decoded decoded;
            if(!decode(instruction.address, decoded))
            {
                previousEnd = 0;
                continue;
            }
            collectRegAccesses(mZydis, accesses);

            // Only explicit single-register definitions are reported. Implicit
            // multi-output instructions (idiv/mul/cpuid/...) always look like
            // dead stores of one of their outputs and are not useful noise.
            bool simpleDefinition = false;
            ZydisRegister simpleRegister = ZYDIS_REGISTER_NONE;
            const auto instructionId = mZydis.GetId();
            // A pop/leave in the epilogue restores a register; reporting the
            // write it replaces as dead is technically true but not useful.
            const bool restoringRegister = instructionId == ZYDIS_MNEMONIC_POP ||
                                           instructionId == ZYDIS_MNEMONIC_LEAVE;
            if(mZydis.OpCount() > 0)
            {
                const auto & dst = mZydis[0];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   dst.visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT &&
                   dst.actions == ZYDIS_OPERAND_ACTION_WRITE)
                {
                    switch(mZydis.GetId())
                    {
                    case ZYDIS_MNEMONIC_MOV:
                    case ZYDIS_MNEMONIC_LEA:
                    case ZYDIS_MNEMONIC_MOVZX:
                    case ZYDIS_MNEMONIC_MOVSX:
                    case ZYDIS_MNEMONIC_MOVSXD:
                        simpleDefinition = true;
                        simpleRegister = largestRegister(dst.reg.value);
                        break;
                    default:
                        break;
                    }
                }
            }

            for(const auto & access : accesses)
            {
                if(!access.read)
                    continue;
                const auto reg = largestRegister(access.reg);
                if(reg != ZYDIS_REGISTER_NONE && writeState[reg].tracked)
                    writeState[reg].read = true;
            }
            for(const auto & access : accesses)
            {
                if(!access.write)
                    continue;
                const auto reg = largestRegister(access.reg);
                if(reg == ZYDIS_REGISTER_NONE || reg == ZYDIS_REGISTER_RSP || reg == ZYDIS_REGISTER_RIP ||
                   reg == ZYDIS_REGISTER_RFLAGS || isStackPointer(reg))
                    continue;
                if(access.bits != 32 && access.bits != 64)
                {
                    // Partial writes leave the upper bits unknown: drop the state.
                    if(writeState[reg].tracked)
                    {
                        writeState[reg] = WriteState();
                        touched.push_back(reg);
                    }
                    continue;
                }
                auto & state = writeState[reg];
                const bool wasTracked = state.tracked;
                if(wasTracked)
                {
                    if(!state.read && state.reportable && !restoringRegister)
                    {
                        Finding finding;
                        finding.address = state.address;
                        finding.related = instruction.address;
                        finding.type = FindingType::DeadStore;
                        finding.detail = "register is overwritten at " + hexAddress(instruction.address) +
                                         " before its previous value is read";
                        mResult.findings.push_back(finding);
                    }
                    state = WriteState();
                }
                state.tracked = true;
                state.address = instruction.address;
                state.read = false;
                state.reportable = simpleDefinition && reg == simpleRegister && reg != ZYDIS_REGISTER_RBP;
                if(!wasTracked)
                    touched.push_back(reg);
            }

            if(instruction.flags & InsnCall)
                resetWrites();

            previousEnd = instruction.address + instruction.length;
            previousFlow = (instruction.flags & (InsnJump | InsnCond | InsnTerm)) != 0;
        }
        resetWrites();

        // ---- opaque predicates (local constant folding) --------------------
        std::unordered_map<ZydisRegister, ConstReg> constants;
        constants.reserve(16);
        CondState condition;
        auto resetBlock = [&]()
        {
            constants.clear();
            condition.valid = false;
        };
        auto eraseRegister = [&](ZydisRegister reg)
        {
            constants.erase(largestRegister(reg));
        };
        auto lookupConstant = [&](ZydisRegister reg, uint64_t & value) -> bool
        {
            auto it = constants.find(largestRegister(reg));
            if(it == constants.end() || !it->second.known)
                return false;
            value = it->second.value;
            return true;
        };
        auto defineConstant = [&](ZydisRegister reg, uint64_t value, unsigned bits)
        {
            if(bits != 32 && bits != 64)
            {
                eraseRegister(reg);
                return;
            }
            ConstReg constant;
            constant.known = true;
            constant.value = value & maskForBits(bits);
            constant.bits = bits;
            constants[largestRegister(reg)] = constant;
        };
        auto operandConstant = [&](uint8_t index, uint64_t & value, unsigned & bits) -> bool
        {
            const auto & op = mZydis[index];
            if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            {
                value = op.imm.value.u;
                bits = op.size;
                return true;
            }
            if(op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                auto it = constants.find(largestRegister(op.reg.value));
                if(it == constants.end() || !it->second.known)
                    return false;
                value = it->second.value;
                bits = std::min<unsigned>(op.size, it->second.bits ? it->second.bits : op.size);
                return true;
            }
            return false;
        };

        previousEnd = 0;
        previousFlow = false;
        for(const auto & instruction : mReachable)
        {
            if(instruction.address != previousEnd || previousFlow || isBlockStart(instruction.address))
                resetBlock();

            Decoded decoded;
            if(!decode(instruction.address, decoded))
            {
                resetBlock();
                previousEnd = 0;
                continue;
            }

            const auto id = mZydis.GetId();
            const auto opCount = mZydis.OpCount();
            bool recognisedFlagWrite = false;

            if(id == ZYDIS_MNEMONIC_MOV && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    const auto dstBits = dst.size;
                    if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    {
                        uint64_t value = src.imm.value.u;
                        if(dst.size == 64 && src.size == 32)
                            value = uint64_t(int64_t(int32_t(value)));
                        defineConstant(dst.reg.value, value, dstBits);
                    }
                    else if(src.type == ZYDIS_OPERAND_TYPE_REGISTER)
                    {
                        uint64_t value = 0;
                        if(lookupConstant(src.reg.value, value))
                            defineConstant(dst.reg.value, value, dstBits);
                        else
                            eraseRegister(dst.reg.value);
                    }
                    else
                        eraseRegister(dst.reg.value);
                }
            }
            else if((id == ZYDIS_MNEMONIC_XOR || id == ZYDIS_MNEMONIC_SUB || id == ZYDIS_MNEMONIC_ADD) && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   largestRegister(dst.reg.value) == largestRegister(src.reg.value) &&
                   id != ZYDIS_MNEMONIC_ADD)
                {
                    const unsigned bits = dst.size;
                    defineConstant(dst.reg.value, 0, bits);
                    setFlagsFromLogical(condition.eflags, 0, bits);
                    condition.valid = true;
                    recognisedFlagWrite = true;
                }
                else if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    const unsigned bits = dst.size;
                    uint64_t a = 0, b = 0;
                    unsigned bBits = bits;
                    if(lookupConstant(dst.reg.value, a) && operandConstant(1, b, bBits))
                    {
                        if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dst.size == 64 && src.size == 32)
                            b = uint64_t(int64_t(int32_t(b)));
                        uint64_t result = 0;
                        if(id == ZYDIS_MNEMONIC_ADD)
                        {
                            result = a + b;
                            setFlagsFromAdd(condition.eflags, a, b, result, bits);
                        }
                        else if(id == ZYDIS_MNEMONIC_XOR)
                        {
                            result = a ^ b;
                            setFlagsFromLogical(condition.eflags, result, bits);
                        }
                        else
                        {
                            result = a - b;
                            setFlagsFromSub(condition.eflags, a, b, result, bits);
                        }
                        defineConstant(dst.reg.value, result, bits);
                        condition.valid = true;
                        recognisedFlagWrite = true;
                    }
                    else
                        eraseRegister(dst.reg.value);
                }
            }
            else if((id == ZYDIS_MNEMONIC_NEG || id == ZYDIS_MNEMONIC_NOT ||
                     id == ZYDIS_MNEMONIC_INC || id == ZYDIS_MNEMONIC_DEC ||
                     id == ZYDIS_MNEMONIC_SHL) && opCount >= 1)
            {
                const auto & dst = mZydis[0];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    const unsigned bits = dst.size;
                    const uint64_t mask = maskForBits(bits);
                    uint64_t a = 0;
                    bool handled = false;
                    if(lookupConstant(dst.reg.value, a))
                    {
                        a &= mask;
                        if(id == ZYDIS_MNEMONIC_NOT)
                        {
                            defineConstant(dst.reg.value, ~a, bits);
                            handled = true;
                        }
                        else if(id == ZYDIS_MNEMONIC_NEG)
                        {
                            const uint64_t result = uint64_t(0) - a;
                            defineConstant(dst.reg.value, result, bits);
                            setFlagsFromSub(condition.eflags, 0, a, result, bits);
                            condition.valid = true;
                            recognisedFlagWrite = true;
                            handled = true;
                        }
                        else if(id == ZYDIS_MNEMONIC_INC || id == ZYDIS_MNEMONIC_DEC)
                        {
                            const bool increment = id == ZYDIS_MNEMONIC_INC;
                            const uint64_t result = (a + (increment ? 1 : uint64_t(~uint64_t(0)))) & mask;
                            defineConstant(dst.reg.value, result, bits);
                            if(condition.valid)
                            {
                                // INC/DEC preserve CF and define the rest.
                                const bool carry = (condition.eflags & 1u) != 0;
                                condition.eflags = kEflagsAllMask;
                                setFlag(condition.eflags, 6, result == 0);
                                setFlag(condition.eflags, 7, ((result >> (bits - 1)) & 1) != 0);
                                setFlag(condition.eflags, 2, parityEven(uint8_t(result & 0xFF)));
                                const uint64_t signBit = uint64_t(1) << (bits - 1);
                                setFlag(condition.eflags, 11, increment ? (a == (signBit - 1)) : (a == signBit));
                                setFlag(condition.eflags, 0, carry);
                            }
                            recognisedFlagWrite = condition.valid;
                            handled = true;
                        }
                        else if(opCount >= 2 && mZydis[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                                mZydis[1].imm.value.u == 1)
                        {
                            // shl reg, 1: CF is the bit shifted out, OF is
                            // CF xor SF(result); wider shifts leave OF
                            // undefined and stay unproven.
                            const uint64_t result = (a << 1) & mask;
                            defineConstant(dst.reg.value, result, bits);
                            const bool carry = ((a >> (bits - 1)) & 1) != 0;
                            setFlagsFromLogical(condition.eflags, result, bits);
                            setFlag(condition.eflags, 0, carry);
                            setFlag(condition.eflags, 11, carry ^ (((result >> (bits - 1)) & 1) != 0));
                            condition.valid = true;
                            recognisedFlagWrite = true;
                            handled = true;
                        }
                    }
                    if(!handled)
                        eraseRegister(dst.reg.value);
                }
            }
            else if((id == ZYDIS_MNEMONIC_MOVZX || id == ZYDIS_MNEMONIC_MOVSX || id == ZYDIS_MNEMONIC_MOVSXD) && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    uint64_t value = 0;
                    if(lookupConstant(src.reg.value, value))
                    {
                        const unsigned srcBits = src.size;
                        uint64_t result = value & maskForBits(srcBits);
                        if(id != ZYDIS_MNEMONIC_MOVZX && srcBits < 64 && ((result >> (srcBits - 1)) & 1) != 0)
                            result |= ~maskForBits(srcBits);
                        defineConstant(dst.reg.value, result, dst.size);
                    }
                    else
                        eraseRegister(dst.reg.value);
                }
            }
            else if(id == ZYDIS_MNEMONIC_AND && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    const unsigned bits = dst.size;
                    uint64_t value = 0;
                    bool known = false;
                    if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    {
                        const uint64_t imm = src.imm.value.u;
                        uint64_t dstValue = 0;
                        if(lookupConstant(dst.reg.value, dstValue) || imm == 0)
                        {
                            value = (imm == 0 ? 0 : dstValue) & imm;
                            known = true;
                        }
                    }
                    else if(src.type == ZYDIS_OPERAND_TYPE_REGISTER)
                    {
                        uint64_t dstValue = 0, srcValue = 0;
                        if(lookupConstant(dst.reg.value, dstValue) && lookupConstant(src.reg.value, srcValue))
                        {
                            value = dstValue & srcValue;
                            known = true;
                        }
                        else
                            eraseRegister(dst.reg.value);
                    }
                    if(known)
                    {
                        defineConstant(dst.reg.value, value, bits);
                        setFlagsFromLogical(condition.eflags, value, bits);
                        condition.valid = true;
                        recognisedFlagWrite = true;
                    }
                    else
                        eraseRegister(dst.reg.value);
                }
            }
            else if(id == ZYDIS_MNEMONIC_OR && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                {
                    const unsigned bits = dst.size;
                    uint64_t value = 0;
                    bool known = false;
                    uint64_t dstValue = 0;
                    if(lookupConstant(dst.reg.value, dstValue))
                    {
                        if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        {
                            value = dstValue | src.imm.value.u;
                            known = true;
                        }
                        else if(src.type == ZYDIS_OPERAND_TYPE_REGISTER)
                        {
                            uint64_t srcValue = 0;
                            if(lookupConstant(src.reg.value, srcValue))
                            {
                                value = dstValue | srcValue;
                                known = true;
                            }
                        }
                    }
                    else if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                            (src.imm.value.u & maskForBits(bits)) == maskForBits(bits))
                    {
                        value = maskForBits(bits);
                        known = true;
                    }
                    if(known)
                    {
                        defineConstant(dst.reg.value, value, bits);
                        setFlagsFromLogical(condition.eflags, value, bits);
                        condition.valid = true;
                        recognisedFlagWrite = true;
                    }
                    else
                        eraseRegister(dst.reg.value);
                }
            }
            else if(id == ZYDIS_MNEMONIC_LEA && opCount >= 2)
            {
                const auto & dst = mZydis[0];
                const auto & src = mZydis[1];
                if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   src.mem.base == ZYDIS_REGISTER_RIP && src.mem.index == ZYDIS_REGISTER_NONE)
                {
                    const uint64_t address = uint64_t(src.mem.disp.value) + instruction.address + instruction.length;
                    defineConstant(dst.reg.value, address, dst.size);
                }
                else if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER && src.type == ZYDIS_OPERAND_TYPE_MEMORY)
                {
                    uint64_t value = uint64_t(src.mem.disp.value);
                    bool known = true;
                    if(src.mem.base != ZYDIS_REGISTER_NONE && src.mem.base != ZYDIS_REGISTER_RIP)
                    {
                        uint64_t base = 0;
                        if(lookupConstant(src.mem.base, base))
                            value += base;
                        else
                            known = false;
                    }
                    if(src.mem.index != ZYDIS_REGISTER_NONE)
                    {
                        uint64_t index = 0;
                        if(lookupConstant(src.mem.index, index))
                            value += index * src.mem.scale;
                        else
                            known = false;
                    }
                    if(known)
                        defineConstant(dst.reg.value, value, dst.size);
                    else
                        eraseRegister(dst.reg.value);
                }
                else if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                    eraseRegister(dst.reg.value);
            }
            else if(id == ZYDIS_MNEMONIC_CMP || id == ZYDIS_MNEMONIC_TEST)
            {
                if(opCount >= 2)
                {
                    const auto & dst = mZydis[0];
                    const auto & src = mZydis[1];
                    unsigned bits = dst.size;
                    uint64_t a = 0, b = 0;
                    unsigned aBits = bits, bBits = bits;
                    bool aKnown = operandConstant(0, a, aBits);
                    bool bKnown = operandConstant(1, b, bBits);
                    if(!aKnown && id == ZYDIS_MNEMONIC_CMP && dst.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       largestRegister(dst.reg.value) == largestRegister(src.reg.value))
                    {
                        a = 0; // cmp reg, reg: operands are equal
                        b = 0;
                        aKnown = bKnown = true;
                    }
                    if(aKnown && bKnown && bits >= 8)
                    {
                        if(id == ZYDIS_MNEMONIC_TEST)
                        {
                            const uint64_t result = a & b;
                            if(dst.type == ZYDIS_OPERAND_TYPE_REGISTER)
                                defineConstant(dst.reg.value, result, bits);
                            setFlagsFromLogical(condition.eflags, result, bits);
                        }
                        else
                        {
                            // cmp r64, imm32 sign-extends the immediate.
                            if(src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dst.size == 64 && src.size == 32)
                                b = uint64_t(int64_t(int32_t(b)));
                            const uint64_t result = a - b;
                            setFlagsFromSub(condition.eflags, a, b, result, bits);
                        }
                        condition.valid = true;
                        recognisedFlagWrite = true;
                    }
                    else
                        condition.valid = false;
                }
            }
            else if(writesFlags(mZydis))
            {
                // Unknown flag writer: the local proof is no longer valid.
                condition.valid = false;
            }

            if(!recognisedFlagWrite && writesFlags(mZydis))
                condition.valid = false;

            // Any instruction that defines a register invalidates its constant
            // unless the pattern above handled it.
            if(!(id == ZYDIS_MNEMONIC_MOV || id == ZYDIS_MNEMONIC_LEA || id == ZYDIS_MNEMONIC_XOR ||
                 id == ZYDIS_MNEMONIC_SUB || id == ZYDIS_MNEMONIC_ADD || id == ZYDIS_MNEMONIC_AND ||
                 id == ZYDIS_MNEMONIC_OR || id == ZYDIS_MNEMONIC_NEG || id == ZYDIS_MNEMONIC_NOT ||
                 id == ZYDIS_MNEMONIC_INC || id == ZYDIS_MNEMONIC_DEC || id == ZYDIS_MNEMONIC_SHL ||
                 id == ZYDIS_MNEMONIC_MOVZX || id == ZYDIS_MNEMONIC_MOVSX ||
                 id == ZYDIS_MNEMONIC_MOVSXD))
            {
                collectRegAccesses(mZydis, accesses);
                for(const auto & access : accesses)
                    if(access.write)
                        eraseRegister(access.reg);
            }

            if((instruction.flags & InsnCond) && condition.valid)
            {
                const bool needsCounter = id == ZYDIS_MNEMONIC_LOOP || id == ZYDIS_MNEMONIC_LOOPE ||
                                          id == ZYDIS_MNEMONIC_LOOPNE || id == ZYDIS_MNEMONIC_JRCXZ ||
                                          id == ZYDIS_MNEMONIC_JECXZ || id == ZYDIS_MNEMONIC_JCXZ;
                bool counterKnown = true;
                uint64_t counter = 0;
                if(needsCounter && !lookupConstant(ZYDIS_REGISTER_RCX, counter))
                    counterKnown = false;
                if(counterKnown)
                {
                    const bool taken = Zydis::IsBranchGoingToExecute(id, condition.eflags, counter);
                    addFinding(instruction.address, taken ? FindingType::OpaquePredicateTaken
                               : FindingType::OpaquePredicateNotTaken,
                               std::string("branch condition is provably ") + (taken ? "taken" : "not taken") +
                               " (eflags=0x" + std::to_string(condition.eflags) + ")");
                }
                condition.valid = false;
            }

            if(instruction.flags & InsnCall)
            {
                constants.clear();
                condition.valid = false;
            }

            previousEnd = instruction.address + instruction.length;
            previousFlow = (instruction.flags & (InsnJump | InsnCond | InsnTerm)) != 0;
        }
    }

    void Engine::addFinding(Address address, FindingType type, const std::string & detail)
    {
        if(isPacked(address))
            return;
        Finding finding;
        finding.address = address;
        finding.type = type;
        finding.detail = detail;
        mResult.findings.push_back(finding);
    }

    void Engine::addRegion(Address start, Address end, RegionKind kind, double confidence,
                           uint32_t instructionCount, const std::string & reason)
    {
        if(isPacked(start))
            return;
        Region region;
        region.start = start;
        region.end = end;
        region.kind = kind;
        region.confidence = confidence;
        region.instructionCount = instructionCount;
        region.reason = reason;
        mResult.regions.push_back(region);
    }

    void Engine::sortResult()
    {
        std::sort(mResult.regions.begin(), mResult.regions.end(), [](const Region & a, const Region & b)
        {
            if(a.start != b.start)
                return a.start < b.start;
            return a.end < b.end;
        });
        std::vector<Region> merged;
        for(const auto & region : mResult.regions)
        {
            if(!merged.empty() && merged.back().kind == region.kind && merged.back().end == region.start)
            {
                merged.back().end = region.end;
                merged.back().instructionCount += region.instructionCount;
                merged.back().confidence = std::max(merged.back().confidence, region.confidence);
                if(!region.reason.empty())
                {
                    if(!merged.back().reason.empty())
                        merged.back().reason += ", ";
                    merged.back().reason += region.reason;
                }
            }
            else
                merged.push_back(region);
        }
        mResult.regions.swap(merged);

        std::sort(mResult.findings.begin(), mResult.findings.end(), [](const Finding & a, const Finding & b)
        {
            if(a.address != b.address)
                return a.address < b.address;
            return int(a.type) < int(b.type);
        });
        mResult.findings.erase(std::unique(mResult.findings.begin(), mResult.findings.end(),
                                           [](const Finding & a, const Finding & b)
        {
            return a.address == b.address && a.type == b.type;
        }), mResult.findings.end());

        std::sort(mResult.functionEntries.begin(), mResult.functionEntries.end());
        mResult.functionEntries.erase(std::unique(mResult.functionEntries.begin(), mResult.functionEntries.end()),
                                      mResult.functionEntries.end());

        mResult.stats.deadRegions = 0;
        mResult.stats.deadBytes = 0;
        mResult.stats.junkBytes = 0;
        for(const auto & region : mResult.regions)
        {
            const size_t size = size_t(region.end - region.start);
            if(region.kind == RegionKind::DeadCode)
            {
                mResult.stats.deadRegions++;
                mResult.stats.deadBytes += size;
            }
            else if(region.kind == RegionKind::Junk)
            {
                mResult.stats.junkBytes += size;
            }
        }
        mResult.stats.findings = mResult.findings.size();
    }

    Result Engine::Analyze(const std::vector<Address>& anchors)
    {
        mResult.clear();
        std::fill(mDecode.begin(), mDecode.end(), 0);
        std::fill(mCover.begin(), mCover.end(), CoverNone);
        std::fill(mStartBits.begin(), mStartBits.end(), 0);
        mReachable.clear();
        mTargets.clear();
        mDataRefs.clear();
        mBlockStarts.clear();

        mResult.stats.bytes = mSize;
        if(mAllExecutable)
            mResult.stats.executableBytes = mSize;
        else
            for(const auto & range : mRanges)
            {
                if(!range.executable)
                    continue;
                const Address begin = std::max(range.start, mBase);
                const Address end = std::min(range.end, mBase + mSize);
                if(end > begin)
                    mResult.stats.executableBytes += size_t(end - begin);
            }

        traverse(anchors);
        if(mOptions.detectObfuscation)
            detectObfuscation();
        if(mOptions.detectDeadCode)
        {
            detectJunkOverJumps();
            scanDeadCode();
        }
        sortResult();
        return mResult;
    }
}
