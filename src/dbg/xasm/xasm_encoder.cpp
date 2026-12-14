/**
 @file xasm_encoder.cpp

 @brief Encoder for xasm.

 The heavy lifting (opcode selection, prefixes, REX/VEX/EVEX fields) is done by
 the Zydis encoder that ships with x64dbg. This file is the policy layer:

  * it converts parsed operands into a ZydisEncoderRequest;
  * it searches the small space of ambiguous choices (memory operand size,
    absolute vs RIP-relative addressing, short vs near branches, implicit k0);
  * it computes relative displacements iteratively;
  * it decodes every produced instruction again and compares it with the
    request. Only instructions that survive the comparison are returned.

 The last point is what makes the engine safe: a wrong size or a truncated
 displacement can never silently reach the debuggee.
*/

#include "xasm_internal.h"

#include <algorithm>
#include <cstring>
#include <vector>

namespace xasm
{
    namespace
    {
        enum class AbsMode
        {
            None,       // regular [base+index*scale+disp]
            Abs32,      // absolute address, 32-bit address size
            Abs64,      // absolute address, 64-bit address size
            Rip,        // absolute address encoded as RIP-relative
            RipGiven    // explicit [rip+disp]
        };

        struct Plan
        {
            std::vector<int> memSizes;         // bytes per memory operand
            std::vector<AbsMode> memModes;     // per memory operand
            bool insertMask = false;
            ZydisRegister mask = ZYDIS_REGISTER_K0;
            bool zeroing = false;
            ZydisInstructionAttributes prefixes = 0;
            ZydisBranchWidth branchWidth = ZYDIS_BRANCH_WIDTH_NONE;
            ZydisAddressSizeHint addressSizeHint = ZYDIS_ADDRESS_SIZE_HINT_NONE;
            bool relativeBranch = false;
            unsigned immWrap = 0;      // 0 = as written, else 32/16/8 bits
            int is4ParsedIndex = -1;   // operand encoded in the is4 nibble
            bool mvexFeatures = false; // fill mvex.* instead of evex.*
        };

        bool Is16BitAddressRegister(ZydisRegister reg)
        {
            return reg == ZYDIS_REGISTER_BX || reg == ZYDIS_REGISTER_BP ||
                   reg == ZYDIS_REGISTER_SI || reg == ZYDIS_REGISTER_DI;
        }

        ZydisDecoder & GetDecoder(Mode mode, bool knc = false)
        {
            // thread_local: the assemble dialog validates on a worker thread
            // while the GUI thread can assemble at the same time, and plugins
            // may call from any thread. A fresh decoder per thread removes
            // any doubt about concurrent DecodeFull calls on shared state.
            thread_local ZydisDecoder decoder64;
            thread_local ZydisDecoder decoder32;
            thread_local ZydisDecoder decoder64Knc;
            thread_local ZydisDecoder decoder32Knc;
            thread_local const bool initialized = []
            {
                ZydisDecoderInit(&decoder64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
                ZydisDecoderInit(&decoder32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
                ZydisDecoderEnableMode(&decoder64, ZYDIS_DECODER_MODE_AMD_BRANCHES, ZYAN_TRUE);
                ZydisDecoderEnableMode(&decoder32, ZYDIS_DECODER_MODE_AMD_BRANCHES, ZYAN_TRUE);
                // KNC/MVEX is a separate instruction set in Zydis 5 and gets its
                // own decoder: in KNC mode every 0x62 prefix is decoded as MVEX.
                ZydisDecoderInit(&decoder64Knc, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
                ZydisDecoderInit(&decoder32Knc, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
                ZydisDecoderEnableMode(&decoder64Knc, ZYDIS_DECODER_MODE_KNC, ZYAN_TRUE);
                ZydisDecoderEnableMode(&decoder32Knc, ZYDIS_DECODER_MODE_KNC, ZYAN_TRUE);
                return true;
            }();
            (void)initialized;
            if(mode == Mode::X64)
                return knc ? decoder64Knc : decoder64;
            return knc ? decoder32Knc : decoder32;
        }

        bool IsRelativeBranchMnemonic(ZydisMnemonic mnemonic)
        {
            switch(mnemonic)
            {
            case ZYDIS_MNEMONIC_JMP:
            case ZYDIS_MNEMONIC_CALL:
            case ZYDIS_MNEMONIC_JB:
            case ZYDIS_MNEMONIC_JBE:
            case ZYDIS_MNEMONIC_JL:
            case ZYDIS_MNEMONIC_JLE:
            case ZYDIS_MNEMONIC_JNB:
            case ZYDIS_MNEMONIC_JNBE:
            case ZYDIS_MNEMONIC_JNL:
            case ZYDIS_MNEMONIC_JNLE:
            case ZYDIS_MNEMONIC_JNO:
            case ZYDIS_MNEMONIC_JNP:
            case ZYDIS_MNEMONIC_JNS:
            case ZYDIS_MNEMONIC_JNZ:
            case ZYDIS_MNEMONIC_JO:
            case ZYDIS_MNEMONIC_JP:
            case ZYDIS_MNEMONIC_JS:
            case ZYDIS_MNEMONIC_JZ:
            case ZYDIS_MNEMONIC_JCXZ:
            case ZYDIS_MNEMONIC_JECXZ:
            case ZYDIS_MNEMONIC_JRCXZ:
            case ZYDIS_MNEMONIC_LOOP:
            case ZYDIS_MNEMONIC_LOOPE:
            case ZYDIS_MNEMONIC_LOOPNE:
            case ZYDIS_MNEMONIC_XBEGIN:
            case ZYDIS_MNEMONIC_JKNZD:
            case ZYDIS_MNEMONIC_JKZD:
                return true;
            default:
                return false;
            }
        }

        unsigned RegisterWidthInBits(const Options & options, ZydisRegister reg)
        {
            return ZydisRegisterGetWidth(options.mode == Mode::X64 ? ZYDIS_MACHINE_MODE_LONG_64 :
                                         ZYDIS_MACHINE_MODE_LEGACY_32, reg);
        }

        int PreferredMemorySize(const Options & options, const Instruction & instruction)
        {
            // Infer from a register operand: "mov [rax], rbx" -> qword,
            // "add [rax], ecx" -> dword.
            for(const auto & other : instruction.operands)
            {
                if(other.type != OperandType::Register)
                    continue;
                unsigned bits = RegisterWidthInBits(options, other.reg);
                if(bits == 8 || bits == 16 || bits == 32 || bits == 64)
                    return (int)(bits / 8);
            }
            // Instructions with an implied operand size.
            switch(instruction.mnemonic)
            {
            case ZYDIS_MNEMONIC_PUSH:
            case ZYDIS_MNEMONIC_POP:
            case ZYDIS_MNEMONIC_CALL:
            case ZYDIS_MNEMONIC_JMP:
            case ZYDIS_MNEMONIC_RET:
                return options.mode == Mode::X64 ? 8 : 4;
            default:
                break;
            }
            return 4;
        }

        std::vector<int> MemorySizeCandidates(const Options & options,
                                              const Instruction & instruction, const Operand & mem)
        {
            if(mem.mem.size > 0)
                return { mem.mem.size };
            std::vector<int> candidates;
            candidates.push_back(PreferredMemorySize(options, instruction));
            // 0 means "no explicit size": some instructions (fxsave, bndstx,
            // aesenc128kl, ...) take an unsized memory operand.
            candidates.push_back(0);
            static const int fallback[] =
            {
                4, 8, 2, 1, 16, 32, 64, 10, 6, 14, 28,
                512, 384, 1024, 4096, 256, // fxsave/xsave/aeskl state areas
                108, 112, 94, 104          // x87 fnsave/frstor state
            };
            for(int size : fallback)
                if(std::find(candidates.begin(), candidates.end(), size) == candidates.end())
                    candidates.push_back(size);
            return candidates;
        }

        bool UsesSegmentPrefix(ZydisRegister segment)
        {
            return segment == ZYDIS_REGISTER_FS || segment == ZYDIS_REGISTER_GS;
        }

        // The segment that the CPU uses when no prefix is present.
        ZydisRegister DefaultSegment(ZydisRegister base)
        {
            switch(base)
            {
            case ZYDIS_REGISTER_RSP:
            case ZYDIS_REGISTER_RBP:
            case ZYDIS_REGISTER_ESP:
            case ZYDIS_REGISTER_EBP:
            case ZYDIS_REGISTER_SP:
            case ZYDIS_REGISTER_BP:
                return ZYDIS_REGISTER_SS;
            default:
                return ZYDIS_REGISTER_DS;
            }
        }

        bool NeedsSegmentPrefix(const Options & options, const Operand & operand)
        {
            if(operand.mem.segment == ZYDIS_REGISTER_NONE)
                return false;
            if(options.mode == Mode::X64)
                return UsesSegmentPrefix(operand.mem.segment);
            return operand.mem.segment != DefaultSegment(operand.mem.base);
        }

        ZydisInstructionAttributes SegmentPrefix(ZydisRegister segment)
        {
            switch(segment)
            {
            case ZYDIS_REGISTER_CS: return ZYDIS_ATTRIB_HAS_SEGMENT_CS;
            case ZYDIS_REGISTER_SS: return ZYDIS_ATTRIB_HAS_SEGMENT_SS;
            case ZYDIS_REGISTER_DS: return ZYDIS_ATTRIB_HAS_SEGMENT_DS;
            case ZYDIS_REGISTER_ES: return ZYDIS_ATTRIB_HAS_SEGMENT_ES;
            case ZYDIS_REGISTER_FS: return ZYDIS_ATTRIB_HAS_SEGMENT_FS;
            case ZYDIS_REGISTER_GS: return ZYDIS_ATTRIB_HAS_SEGMENT_GS;
            default: return 0;
            }
        }

        // Wraps an immediate to a narrower operand width (with sign extension).
        // This is what makes "mov eax, 0xFFFFFFFF" encode as B8 FF FF FF FF:
        // the encoder expects a signed 32-bit value for a 32-bit operand.
        uint64_t WrapImmediate(uint64_t value, unsigned bits)
        {
            if(bits == 0 || bits >= 64)
                return value;
            const uint64_t mask = (1ull << bits) - 1;
            value &= mask;
            if(value & (1ull << (bits - 1)))
                value |= ~mask;
            return value;
        }

        // Builds the encoder request for one plan.
        bool BuildRequest(const Options & options, const Instruction & instruction, const Plan & plan,
                          ZydisEncoderRequest & request, int & branchOperandIndex,
                          int & branchParsedIndex, int & ripOperandIndex, int & ripParsedIndex,
                          std::string & why)
        {
            memset(&request, 0, sizeof(request));
            request.machine_mode = options.mode == Mode::X64 ? ZYDIS_MACHINE_MODE_LONG_64 :
                                   ZYDIS_MACHINE_MODE_LEGACY_32;
            request.mnemonic = instruction.mnemonic;
            request.prefixes = plan.prefixes;
            request.branch_width = plan.branchWidth;
            request.address_size_hint = plan.addressSizeHint;
            request.operand_size_hint = instruction.operandSizeHint;
            request.evex.no_flags = instruction.noFlags ? ZYAN_TRUE : ZYAN_FALSE;
            request.evex.default_flags = instruction.defaultFlags;

            // Zydis 5 derives the allowed encoding family from the non-empty
            // EVEX/MVEX feature group (see ZydisGetViableEncodings).

            branchOperandIndex = -1;
            branchParsedIndex = -1;
            ripOperandIndex = -1;
            ripParsedIndex = -1;
            request.operand_count = 0;

            const ZydisRegister maskRegister =
                plan.mask == ZYDIS_REGISTER_NONE ? ZYDIS_REGISTER_K0 : plan.mask;
            const bool wantsMask = plan.insertMask || instruction.anyMask;

            size_t memCounter = 0;
            for(size_t i = 0; i < instruction.operands.size(); i++)
            {
                if(wantsMask && i == 1)
                {
                    if(request.operand_count >= ZYDIS_ENCODER_MAX_OPERANDS)
                    {
                        why = "too many operands";
                        return false;
                    }
                    auto & mask = request.operands[request.operand_count++];
                    mask.type = ZYDIS_OPERAND_TYPE_REGISTER;
                    mask.reg.value = maskRegister;
                }
                if(request.operand_count >= ZYDIS_ENCODER_MAX_OPERANDS)
                {
                    why = "too many operands";
                    return false;
                }

                const auto & operand = instruction.operands[i];
                auto & op = request.operands[request.operand_count++];
                switch(operand.type)
                {
                case OperandType::Register:
                    op.type = ZYDIS_OPERAND_TYPE_REGISTER;
                    op.reg.value = operand.reg;
                    op.reg.is4 = (int)i == plan.is4ParsedIndex ? ZYAN_TRUE : ZYAN_FALSE;
                    break;
                case OperandType::Memory:
                {
                    op.type = ZYDIS_OPERAND_TYPE_MEMORY;
                    op.mem.base = operand.mem.base;
                    op.mem.index = operand.mem.index;
                    op.mem.scale = operand.mem.index == ZYDIS_REGISTER_NONE ? 0 : operand.mem.scale;
                    op.mem.displacement = operand.mem.displacement;
                    op.mem.size = (ZyanU16)(memCounter < plan.memSizes.size() ?
                                            plan.memSizes[memCounter] : 0);

                    if(operand.mem.absolute)
                    {
                        AbsMode mode = memCounter < plan.memModes.size() ? plan.memModes[memCounter] :
                                       AbsMode::Abs64;
                        if(mode == AbsMode::Rip)
                        {
                            op.mem.base = ZYDIS_REGISTER_RIP;
                            op.mem.index = ZYDIS_REGISTER_NONE;
                            op.mem.scale = 0;
                            op.mem.displacement = 0;
                            ripOperandIndex = (int)request.operand_count - 1;
                            ripParsedIndex = (int)i;
                        }
                        else
                        {
                            op.mem.base = ZYDIS_REGISTER_NONE;
                            op.mem.index = ZYDIS_REGISTER_NONE;
                            op.mem.scale = 0;
                            if(mode == AbsMode::Abs32)
                            {
                                if(request.address_size_hint == ZYDIS_ADDRESS_SIZE_HINT_NONE)
                                    request.address_size_hint = ZYDIS_ADDRESS_SIZE_HINT_32;
                                // 32-bit address size zero-extends the value;
                                // the encoder wants a signed 32-bit displacement.
                                op.mem.displacement = (int64_t)(int32_t)(uint32_t)operand.mem.displacement;
                            }
                        }
                    }
                    else if(operand.mem.ripRelative)
                    {
                        op.mem.base = ZYDIS_REGISTER_RIP;
                        op.mem.index = ZYDIS_REGISTER_NONE;
                        op.mem.scale = 0;
                        op.mem.displacement = operand.mem.displacement;
                    }
                    else
                    {
                        // 16-bit addressing in 32-bit code: [bx+si] and friends.
                        if(options.mode == Mode::X86 &&
                                (Is16BitAddressRegister(operand.mem.base) ||
                                 Is16BitAddressRegister(operand.mem.index)))
                            request.address_size_hint = ZYDIS_ADDRESS_SIZE_HINT_16;
                    }

                    if(NeedsSegmentPrefix(options, operand))
                        request.prefixes |= SegmentPrefix(operand.mem.segment);
                    memCounter++;
                    break;
                }
                case OperandType::Immediate:
                    op.type = ZYDIS_OPERAND_TYPE_IMMEDIATE;
                    op.imm.u = WrapImmediate(operand.imm, plan.immWrap);
                    if(plan.relativeBranch)
                    {
                        branchOperandIndex = (int)request.operand_count - 1;
                        branchParsedIndex = (int)i;
                    }
                    break;
                case OperandType::Pointer:
                    op.type = ZYDIS_OPERAND_TYPE_POINTER;
                    op.ptr.segment = operand.ptrSegment;
                    op.ptr.offset = operand.ptrOffset;
                    if(instruction.mnemonic == ZYDIS_MNEMONIC_JMP ||
                            instruction.mnemonic == ZYDIS_MNEMONIC_CALL)
                        request.branch_type = ZYDIS_BRANCH_TYPE_FAR;
                    break;
                default:
                    why = "unsupported operand";
                    return false;
                }
            }
            if(wantsMask && instruction.operands.size() < 2)
            {
                if(request.operand_count >= ZYDIS_ENCODER_MAX_OPERANDS)
                {
                    why = "too many operands";
                    return false;
                }
                auto & mask = request.operands[request.operand_count++];
                mask.type = ZYDIS_OPERAND_TYPE_REGISTER;
                mask.reg.value = maskRegister;
            }

            // EVEX/MVEX decorations. Zydis 5 infers the required encoding
            // family from which group of fields is non-empty, so an attempt
            // must fill exactly one of them.
            if(plan.mvexFeatures)
            {
                if(instruction.rounding != ZYDIS_ROUNDING_MODE_NONE)
                    request.mvex.rounding = instruction.rounding;
                if(instruction.hasSae)
                    request.mvex.sae = ZYAN_TRUE;
                if(instruction.hasEvictionHint)
                    request.mvex.eviction_hint = ZYAN_TRUE;
                if(instruction.swizzle != ZYDIS_SWIZZLE_MODE_NONE)
                    request.mvex.swizzle = instruction.swizzle;
                if(instruction.conversion != ZYDIS_CONVERSION_MODE_NONE)
                    request.mvex.conversion = instruction.conversion;
                if(instruction.hasBroadcast)
                {
                    for(const auto & operand : instruction.operands)
                        if(operand.broadcast)
                        {
                            request.mvex.broadcast = operand.broadcastMode;
                            break;
                        }
                }
            }
            else
            {
                if(instruction.rounding != ZYDIS_ROUNDING_MODE_NONE)
                {
                    request.evex.rounding = instruction.rounding;
                    // EVEX requires SAE together with a rounding mode.
                    request.evex.sae = ZYAN_TRUE;
                }
                if(instruction.hasSae)
                    request.evex.sae = ZYAN_TRUE;
                if(instruction.hasBroadcast)
                {
                    for(const auto & operand : instruction.operands)
                        if(operand.broadcast)
                        {
                            request.evex.broadcast = operand.broadcastMode;
                            break;
                        }
                }
                request.evex.zeroing_mask = plan.zeroing ? ZYAN_TRUE : ZYAN_FALSE;
            }
            if(instruction.forceFar &&
                    (instruction.mnemonic == ZYDIS_MNEMONIC_JMP ||
                     instruction.mnemonic == ZYDIS_MNEMONIC_CALL) &&
                    request.branch_type == ZYDIS_BRANCH_TYPE_NONE)
                request.branch_type = ZYDIS_BRANCH_TYPE_FAR;
            return true;
        }

        bool CleanImmediateEqual(uint64_t decoded, uint64_t wanted, unsigned bits)
        {
            if(bits == 0 || bits > 64)
                bits = 64;
            if(bits == 64)
                return decoded == wanted;
            const uint64_t mask = (1ull << bits) - 1;
            // Reject values that do not fit the operand: they would be
            // silently truncated by the CPU.
            const uint64_t high = wanted & ~mask;
            if(high != 0 && high != ~mask)
                return false;
            return (decoded & mask) == (wanted & mask);
        }

        // Compares the decoded instruction with the request and the parsed
        // operands. Returns false (and a reason) when they differ.
        bool Verify(const Options & options, const Instruction & instruction, const Plan & plan,
                    const uint8_t* bytes, size_t length, std::string & why)
        {
            ZydisDecodedInstruction decoded;
            ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
            memset(&decoded, 0, sizeof(decoded));
            memset(decodedOperands, 0, sizeof(decodedOperands));
            if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode, plan.mvexFeatures),
                             bytes, length, &decoded, decodedOperands)))
            {
                why = "decoder rejected the encoded bytes";
                return false;
            }
            if(decoded.length != length)
            {
                why = "encoded length mismatch";
                return false;
            }
            // Accepted aliases where the encoding is a shorter instruction.
            if(instruction.mnemonic == ZYDIS_MNEMONIC_XCHG &&
                    decoded.mnemonic == ZYDIS_MNEMONIC_NOP &&
                    instruction.operands.size() == 2 &&
                    instruction.operands[0].type == OperandType::Register &&
                    instruction.operands[1].type == OperandType::Register &&
                    instruction.operands[0].reg == instruction.operands[1].reg)
                return true;
            if(instruction.mnemonic == ZYDIS_MNEMONIC_INT &&
                    decoded.mnemonic == ZYDIS_MNEMONIC_INT3 &&
                    instruction.operands.size() == 1 &&
                    instruction.operands[0].type == OperandType::Immediate &&
                    instruction.operands[0].imm == 3)
                return true;

            if(!EquivalentMnemonic(instruction.mnemonic, decoded.mnemonic))
            {
                // xchg eax, eax is encoded as nop; int 3 is encoded as int3.
                // Both decode as a shorter instruction with different operands.
                if(instruction.mnemonic == ZYDIS_MNEMONIC_XCHG &&
                        decoded.mnemonic == ZYDIS_MNEMONIC_NOP &&
                        instruction.operands.size() == 2 &&
                        instruction.operands[0].type == OperandType::Register &&
                        instruction.operands[1].type == OperandType::Register &&
                        instruction.operands[0].reg == instruction.operands[1].reg)
                    return true;
                if(instruction.mnemonic == ZYDIS_MNEMONIC_INT &&
                        decoded.mnemonic == ZYDIS_MNEMONIC_INT3 &&
                        instruction.operands.size() == 1 &&
                        instruction.operands[0].type == OperandType::Immediate &&
                        instruction.operands[0].imm == 3)
                    return true;
                why = std::string("mnemonic mismatch (encoded as ") +
                      ZydisMnemonicGetString(decoded.mnemonic) + ")";
                return false;
            }

            // Prefixes.
            auto hasAttr = [&](ZydisInstructionAttributes attr) { return (decoded.attributes & attr) != 0; };
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_LOCK) && !hasAttr(ZYDIS_ATTRIB_HAS_LOCK))
                return why = "lock prefix lost", false;
            if((plan.prefixes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE)) &&
                    !hasAttr(ZYDIS_ATTRIB_HAS_REP) && !hasAttr(ZYDIS_ATTRIB_HAS_REPE))
                return why = "rep prefix lost", false;
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_REPNE) && !hasAttr(ZYDIS_ATTRIB_HAS_REPNE))
                return why = "repne prefix lost", false;
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_BND) && !hasAttr(ZYDIS_ATTRIB_HAS_BND))
                return why = "bnd prefix lost", false;
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_NOTRACK) && !hasAttr(ZYDIS_ATTRIB_HAS_NOTRACK))
                return why = "notrack prefix lost", false;
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_XACQUIRE) && !hasAttr(ZYDIS_ATTRIB_HAS_XACQUIRE))
                return why = "xacquire prefix lost", false;
            if((plan.prefixes & ZYDIS_ATTRIB_HAS_XRELEASE) && !hasAttr(ZYDIS_ATTRIB_HAS_XRELEASE))
                return why = "xrelease prefix lost", false;

            // EVEX decorations.
            if(plan.zeroing &&
                    decoded.avx.mask.mode != ZYDIS_MASK_MODE_ZEROING &&
                    decoded.avx.mask.mode != ZYDIS_MASK_MODE_CONTROL_ZEROING)
                return why = "zeroing mask lost", false;
            if(instruction.hasBroadcast)
            {
                ZydisBroadcastMode expected = ZYDIS_BROADCAST_MODE_NONE;
                for(const auto & operand : instruction.operands)
                    if(operand.broadcast)
                    {
                        expected = operand.broadcastMode;
                        break;
                    }
                if(expected != ZYDIS_BROADCAST_MODE_NONE &&
                        decoded.avx.broadcast.mode != expected)
                    return why = "broadcast mode mismatch", false;
                if(expected == ZYDIS_BROADCAST_MODE_NONE &&
                        decoded.avx.broadcast.mode == ZYDIS_BROADCAST_MODE_NONE &&
                        !decoded.avx.broadcast.is_static)
                    return why = "broadcast mode lost", false;
            }
            if(instruction.swizzle != ZYDIS_SWIZZLE_MODE_NONE &&
                    decoded.avx.swizzle.mode != instruction.swizzle)
                return why = "swizzle mode lost", false;
            if(instruction.conversion != ZYDIS_CONVERSION_MODE_NONE &&
                    decoded.avx.conversion.mode != instruction.conversion)
                return why = "conversion mode lost", false;
            if(instruction.hasEvictionHint && !decoded.avx.has_eviction_hint)
                return why = "eviction hint lost", false;
            if(instruction.rounding != ZYDIS_ROUNDING_MODE_NONE &&
                    decoded.avx.rounding.mode != instruction.rounding)
                return why = "rounding mode lost", false;
            if(instruction.hasSae && !decoded.avx.has_sae)
                return why = "sae flag lost", false;
            if(instruction.noFlags != (decoded.apx.has_nf != 0))
                return why = "APX no-flags decorator lost", false;
            if(decoded.apx.default_flags != instruction.defaultFlags)
                return why = "APX default-flags decorator lost", false;

            // Operands: walk the decoded list, skipping the implicit k0 mask
            // operand when the user did not write one.
            const bool userMask = instruction.anyMask;
            size_t parsedIndex = 0;
            bool sawMaskOperand = false;
            for(ZyanU8 i = 0; i < decoded.operand_count_visible; i++)
            {
                const auto & decodedOp = decodedOperands[i];
                if(decodedOp.encoding == ZYDIS_OPERAND_ENCODING_MASK)
                {
                    sawMaskOperand = true;
                    if(userMask)
                    {
                        if(decodedOp.reg.value != instruction.mask)
                            return why = "mask register mismatch", false;
                    }
                    else if(decodedOp.reg.value != ZYDIS_REGISTER_K0)
                    {
                        return why = "unexpected mask register", false;
                    }
                    continue;
                }
                if(parsedIndex >= instruction.operands.size())
                    return why = "too many decoded operands", false;
                const auto & parsed = instruction.operands[parsedIndex];

                switch(decodedOp.type)
                {
                case ZYDIS_OPERAND_TYPE_REGISTER:
                    if(parsed.type != OperandType::Register || parsed.reg != decodedOp.reg.value)
                        return why = "register operand mismatch", false;
                    break;
                case ZYDIS_OPERAND_TYPE_MEMORY:
                {
                    if(parsed.type != OperandType::Memory)
                        return why = "memory operand mismatch", false;
                    if(parsed.sizeExplicit && decodedOp.size != 0 &&
                            decodedOp.size / 8 != (unsigned)parsed.mem.size)
                        return why = "memory operand size mismatch", false;
                    if(parsed.mem.segment != ZYDIS_REGISTER_NONE &&
                            decodedOp.mem.segment != parsed.mem.segment)
                        return why = "segment override lost", false;
                    if(parsed.mem.absolute)
                    {
                        ZyanU64 absolute = 0;
                        if(!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&decoded, &decodedOp,
                                         options.address, &absolute)))
                            return why = "cannot compute the absolute memory address", false;
                        if(options.mode == Mode::X86)
                        {
                            if((absolute & 0xFFFFFFFF) !=
                                    ((uint64_t)parsed.mem.displacement & 0xFFFFFFFF))
                                return why = "absolute memory address mismatch", false;
                        }
                        else if(absolute != (ZyanU64)parsed.mem.displacement)
                            return why = "absolute memory address mismatch", false;
                    }
                    else if(parsed.mem.ripRelative)
                    {
                        if(decodedOp.mem.base != ZYDIS_REGISTER_RIP)
                            return why = "rip-relative memory lost", false;
                        if((uint64_t)decodedOp.mem.disp.value !=
                                (uint64_t)parsed.mem.displacement)
                            return why = "rip displacement mismatch", false;
                    }
                    else
                    {
                        if(decodedOp.mem.base != parsed.mem.base)
                            return why = "memory base mismatch", false;
                        if(decodedOp.mem.index != parsed.mem.index)
                            return why = "memory index mismatch", false;
                        if(parsed.mem.index != ZYDIS_REGISTER_NONE &&
                                decodedOp.mem.scale != parsed.mem.scale)
                            return why = "memory scale mismatch", false;
                        if((uint64_t)decodedOp.mem.disp.value != (uint64_t)parsed.mem.displacement)
                            return why = "memory displacement mismatch", false;
                    }
                    break;
                }
                case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                {
                    if(parsed.type != OperandType::Immediate)
                        return why = "immediate operand mismatch", false;
                    if(decodedOp.imm.is_relative)
                    {
                        ZyanU64 target = 0;
                        if(!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&decoded, &decodedOp,
                                         options.address, &target)))
                            return why = "cannot compute the branch target", false;
                        if(options.mode == Mode::X86)
                        {
                            if((target & 0xFFFFFFFF) != (parsed.imm & 0xFFFFFFFF))
                                return why = "branch target mismatch", false;
                        }
                        else if(target != parsed.imm)
                            return why = "branch target mismatch", false;
                    }
                    else
                    {
                        unsigned bits = decoded.operand_width ? decoded.operand_width :
                                        (decodedOp.size ? decodedOp.size : 64);
                        if(!CleanImmediateEqual(decodedOp.imm.value.u, parsed.imm, bits))
                            return why = "immediate value mismatch", false;
                    }
                    break;
                }
                case ZYDIS_OPERAND_TYPE_POINTER:
                    if(parsed.type != OperandType::Pointer ||
                            parsed.ptrSegment != decodedOp.ptr.segment ||
                            parsed.ptrOffset != decodedOp.ptr.offset)
                        return why = "far pointer mismatch", false;
                    break;
                default:
                    return why = "unknown operand type", false;
                }
                parsedIndex++;
            }
            (void)sawMaskOperand;
            if(parsedIndex != instruction.operands.size())
                return why = "missing decoded operands", false;
            return true;
        }

        bool EncodeOnce(const ZydisEncoderRequest & request, EncodeResult & result, std::string & why)
        {
            uint8_t buffer[15] = {};
            ZyanUSize length = sizeof(buffer);
            auto status = ZydisEncoderEncodeInstruction(&request, buffer, &length);
            if(!ZYAN_SUCCESS(status))
            {
                char message[64];
                snprintf(message, sizeof(message), "encoder status 0x%08X", (unsigned)status);
                why = message;
                return false;
            }
            if(length == 0 || length > 15)
            {
                why = "invalid encoded length";
                return false;
            }
            memcpy(result.bytes, buffer, length);
            result.length = (uint8_t)length;
            return true;
        }

        // Encodes one plan, computing the branch displacement and the
        // RIP-relative displacement iteratively (they depend on the final
        // instruction length).
        bool EncodePlan(const Options & options, const Instruction & instruction, const Plan & plan,
                        EncodeResult & result, std::string & why)
        {
            ZydisEncoderRequest request;
            int branchIndex = -1;
            int branchParsed = -1;
            int ripIndex = -1;
            int ripParsed = -1;
            if(!BuildRequest(options, instruction, plan, request, branchIndex, branchParsed,
                             ripIndex, ripParsed, why))
                return false;

            uint64_t branchTarget = 0;
            uint64_t ripTarget = 0;
            if(branchIndex >= 0)
            {
                if(branchParsed < 0 || branchParsed >= (int)instruction.operands.size() ||
                        instruction.operands[branchParsed].type != OperandType::Immediate)
                    return why = "branch operand is not an immediate", false;
                branchTarget = instruction.operands[branchParsed].imm;
            }
            if(ripIndex >= 0)
            {
                if(ripParsed < 0 || ripParsed >= (int)instruction.operands.size())
                    return why = "internal: bad RIP operand", false;
                ripTarget = (uint64_t)instruction.operands[ripParsed].mem.displacement;
            }

            int64_t displacement = 0;
            auto wrapDisplacement = [&](int64_t value) -> int64_t
            {
                // In 32-bit mode IP wraps around 2^32, so a relative branch can
                // target the "negative" half of the address space. The encoder
                // needs the signed 8/16/32-bit displacement.
                if(options.mode == Mode::X64 && plan.branchWidth != ZYDIS_BRANCH_WIDTH_8)
                    return value;
                switch(plan.branchWidth)
                {
                case ZYDIS_BRANCH_WIDTH_8: return (int8_t)(uint8_t)value;
                case ZYDIS_BRANCH_WIDTH_16: return (int16_t)(uint16_t)value;
                case ZYDIS_BRANCH_WIDTH_32: return (int32_t)(uint32_t)value;
                default: return value;
                }
            };
            for(int iteration = 0; iteration < 8; iteration++)
            {
                if(branchIndex >= 0)
                    request.operands[branchIndex].imm.u = (uint64_t)displacement;
                if(ripIndex >= 0)
                    request.operands[ripIndex].mem.displacement = displacement;
                if(!EncodeOnce(request, result, why))
                    return false;

                bool changed = false;
                int64_t next = displacement;
                if(branchIndex >= 0)
                {
                    next = wrapDisplacement((int64_t)(branchTarget - (options.address + result.length)));
                    changed = next != displacement;
                }
                if(ripIndex >= 0)
                {
                    int64_t ripNext = (int64_t)(ripTarget - (options.address + result.length));
                    if(ripNext != displacement)
                        changed = true;
                    if(branchIndex < 0)
                        next = ripNext;
                }
                if(!changed)
                    break;
                displacement = next;
            }

            return Verify(options, instruction, plan, result.bytes, result.length, why);
        }

        bool IsRelativeBranch(const Instruction & instruction)
        {
            return IsRelativeBranchMnemonic(instruction.mnemonic) &&
                   !instruction.operands.empty() &&
                   instruction.operands.back().type == OperandType::Immediate;
        }

        // Far immediate branches (jmp/call seg:offset) are a legacy 32-bit
        // form; the bundled encoder does not expose them, so encode them here.
        bool EncodeFarBranch(const Options & options, const Instruction & instruction,
                             EncodeResult & result, std::string & error)
        {
            if(options.mode == Mode::X64)
            {
                error = "far immediate branch is not available in 64-bit mode; "
                        "use 'jmp fword ptr [mem]'";
                return false;
            }
            const auto & operand = instruction.operands[0];
            const bool isCall = instruction.mnemonic == ZYDIS_MNEMONIC_CALL;
            const bool operand16 = instruction.operandSizeHint == ZYDIS_OPERAND_SIZE_HINT_16;
            uint8_t bytes[8] = {};
            size_t length = 0;
            if(operand16)
                bytes[length++] = 0x66;
            bytes[length++] = isCall ? 0x9A : 0xEA;
            if(operand16)
            {
                bytes[length++] = (uint8_t)(operand.ptrOffset & 0xFF);
                bytes[length++] = (uint8_t)((operand.ptrOffset >> 8) & 0xFF);
            }
            else
            {
                bytes[length++] = (uint8_t)(operand.ptrOffset & 0xFF);
                bytes[length++] = (uint8_t)((operand.ptrOffset >> 8) & 0xFF);
                bytes[length++] = (uint8_t)((operand.ptrOffset >> 16) & 0xFF);
                bytes[length++] = (uint8_t)((operand.ptrOffset >> 24) & 0xFF);
            }
            bytes[length++] = (uint8_t)(operand.ptrSegment & 0xFF);
            bytes[length++] = (uint8_t)((operand.ptrSegment >> 8) & 0xFF);
            if(length > sizeof(result.bytes))
            {
                error = "instruction is too long";
                return false;
            }
            ZydisDecodedInstruction decoded;
            ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
            memset(&decoded, 0, sizeof(decoded));
            if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode), bytes, length,
                             &decoded, decodedOperands)))
            {
                error = "far branch encoding was rejected by the decoder";
                return false;
            }
            if(decoded.mnemonic != instruction.mnemonic ||
                    decoded.operand_count_visible < 1 ||
                    decodedOperands[0].type != ZYDIS_OPERAND_TYPE_POINTER ||
                    decodedOperands[0].ptr.segment != operand.ptrSegment ||
                    decodedOperands[0].ptr.offset != operand.ptrOffset)
            {
                error = "far branch encoding verification failed";
                return false;
            }
            memcpy(result.bytes, bytes, length);
            result.length = (uint8_t)length;
            return true;
        }

        // ret far [imm16]: CA imm16 / CB. The Zydis encoder only models the
        // near form, so the far return is encoded by hand.
        bool EncodeFarReturn(const Options & options, const Instruction & instruction,
                             EncodeResult & result, std::string & error)
        {
            uint8_t bytes[4] = {};
            size_t length = 0;
            uint64_t immediate = 0;
            if(!instruction.operands.empty())
            {
                if(instruction.operands.size() != 1 ||
                        instruction.operands[0].type != OperandType::Immediate)
                {
                    error = "ret far accepts only an optional 16-bit immediate";
                    return false;
                }
                // Reject values that do not fit instead of truncating:
                // 'ret far 0x12345' must not silently become 'ret far 0x2345'.
                const uint64_t high = instruction.operands[0].imm & ~0xFFFFull;
                if(high != 0 && high != ~0xFFFFull)
                {
                    error = "ret far immediate does not fit in 16 bits";
                    return false;
                }
                immediate = instruction.operands[0].imm & 0xFFFF;
                bytes[length++] = 0xCA;
                bytes[length++] = (uint8_t)(immediate & 0xFF);
                bytes[length++] = (uint8_t)((immediate >> 8) & 0xFF);
            }
            else
            {
                bytes[length++] = 0xCB;
            }

            ZydisDecodedInstruction decoded;
            ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
            memset(&decoded, 0, sizeof(decoded));
            if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode), bytes, length,
                             &decoded, decodedOperands)))
            {
                error = "far return encoding was rejected by the decoder";
                return false;
            }
            if(decoded.mnemonic != ZYDIS_MNEMONIC_RET ||
                    decoded.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR)
            {
                error = "far return encoding verification failed";
                return false;
            }
            if(!instruction.operands.empty())
            {
                if(decoded.operand_count_visible < 1 ||
                        decodedOperands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
                        (decodedOperands[0].imm.value.u & 0xFFFF) != immediate)
                {
                    error = "far return immediate verification failed";
                    return false;
                }
            }
            memcpy(result.bytes, bytes, length);
            result.length = (uint8_t)length;
            return true;
        }
        // movabs r64, imm64: the explicit 10-byte form. The normal "mov" path
        // would pick the shorter sign-extended imm32 encoding.
        bool EncodeMovabs(const Options & options, const Instruction & instruction,
                          EncodeResult & result, std::string & error)
        {
            if(options.mode != Mode::X64 || instruction.operands.size() != 2 ||
                    instruction.operands[0].type != OperandType::Register ||
                    instruction.operands[1].type != OperandType::Immediate ||
                    ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, instruction.operands[0].reg) != 64)
            {
                error = "movabs expects a 64-bit register and a 64-bit immediate";
                return false;
            }
            const ZydisRegister reg = instruction.operands[0].reg;
            const ZyanI8 id = ZydisRegisterGetId(reg);
            if(id < 0)
            {
                error = "movabs: invalid register";
                return false;
            }
            uint8_t bytes[10] = {};
            bytes[0] = 0x48;
            if(id >= 8)
                bytes[0] |= 0x01; // REX.B
            bytes[1] = (uint8_t)(0xB8 + (id & 7));
            const uint64_t value = instruction.operands[1].imm;
            for(int i = 0; i < 8; i++)
                bytes[2 + i] = (uint8_t)((value >> (8 * i)) & 0xFF);

            ZydisDecodedInstruction decoded;
            ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
            memset(&decoded, 0, sizeof(decoded));
            if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode), bytes, sizeof(bytes),
                             &decoded, decodedOperands)) ||
                    decoded.mnemonic != ZYDIS_MNEMONIC_MOV ||
                    decoded.operand_count_visible != 2 ||
                    decodedOperands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
                    decodedOperands[0].reg.value != reg ||
                    decodedOperands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
                    decodedOperands[1].imm.value.u != value)
            {
                error = "movabs encoding verification failed";
                return false;
            }
            memcpy(result.bytes, bytes, sizeof(bytes));
            result.length = sizeof(bytes);
            return true;
        }

        // xbegin rel32: C7 F8 disp32. Zydis 4.0 cannot encode XBEGIN, so it is
        // emitted by hand.
        bool EncodeXbegin(const Options & options, const Instruction & instruction,
                          EncodeResult & result, std::string & error)
        {
            if(instruction.operands.size() != 1 ||
                    instruction.operands[0].type != OperandType::Immediate)
            {
                error = "xbegin expects a single target address";
                return false;
            }
            const uint64_t target = instruction.operands[0].imm;
            for(int iteration = 0; iteration < 4; iteration++)
            {
                const uint64_t length = 6; // C7 F8 + rel32
                const int64_t displacement = (int64_t)(target - (options.address + length));
                if(displacement < INT32_MIN || displacement > INT32_MAX)
                {
                    error = "xbegin target is out of range";
                    return false;
                }
                uint8_t bytes[6] = { 0xC7, 0xF8,
                                     (uint8_t)(displacement & 0xFF),
                                     (uint8_t)((displacement >> 8) & 0xFF),
                                     (uint8_t)((displacement >> 16) & 0xFF),
                                     (uint8_t)((displacement >> 24) & 0xFF)
                                   };
                ZydisDecodedInstruction decoded;
                ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
                memset(&decoded, 0, sizeof(decoded));
                if(!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode), bytes, length,
                                 &decoded, decodedOperands)))
                {
                    error = "xbegin encoding was rejected by the decoder";
                    return false;
                }
                ZyanU64 decodedTarget = 0;
                if(decoded.mnemonic != ZYDIS_MNEMONIC_XBEGIN || decoded.operand_count_visible < 1 ||
                        !ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&decoded, &decodedOperands[0],
                                     options.address, &decodedTarget)) ||
                        decodedTarget != target)
                {
                    error = "xbegin encoding verification failed";
                    return false;
                }
                memcpy(result.bytes, bytes, length);
                result.length = (uint8_t)length;
                return true;
            }
            return false;
        }
    }

    bool EncodeInstruction(const Options & options, const Instruction & instruction,
                           EncodeResult & result, std::string & error)
    {
        result = EncodeResult();
        if(instruction.mnemonic == ZYDIS_MNEMONIC_INVALID)
        {
            error = "invalid mnemonic";
            return false;
        }
        if(instruction.operands.size() > ZYDIS_ENCODER_MAX_OPERANDS)
        {
            error = "too many operands";
            return false;
        }

        // "xchg eax, eax" has the canonical one-byte NOP encoding. Zydis 5's
        // encoder sometimes picks the longer 87 C0 form instead.
        if(instruction.mnemonic == ZYDIS_MNEMONIC_XCHG &&
                instruction.operands.size() == 2 &&
                instruction.operands[0].type == OperandType::Register &&
                instruction.operands[1].type == OperandType::Register &&
                instruction.operands[0].reg == instruction.operands[1].reg)
        {
            const unsigned width = ZydisRegisterGetWidth(
                                       options.mode == Mode::X64 ? ZYDIS_MACHINE_MODE_LONG_64 :
                                       ZYDIS_MACHINE_MODE_LEGACY_32,
                                       instruction.operands[0].reg);
            if(width == 32 || width == 64)
            {
                const uint8_t bytes[] = { 0x90 };
                result.bytes[0] = bytes[0];
                result.length = 1;
                return true;
            }
        }

        // "int 3" has the dedicated one-byte encoding CC.
        if(instruction.mnemonic == ZYDIS_MNEMONIC_INT &&
                instruction.operands.size() == 1 &&
                instruction.operands[0].type == OperandType::Immediate &&
                instruction.operands[0].imm == 3)
        {
            const uint8_t bytes[] = { 0xCC };
            ZydisDecodedInstruction decoded;
            ZydisDecodedOperand decodedOperands[ZYDIS_MAX_OPERAND_COUNT];
            memset(&decoded, 0, sizeof(decoded));
            if(ZYAN_SUCCESS(ZydisDecoderDecodeFull(&GetDecoder(options.mode), bytes, 1,
                             &decoded, decodedOperands)) &&
                    decoded.mnemonic == ZYDIS_MNEMONIC_INT3)
            {
                result.bytes[0] = 0xCC;
                result.length = 1;
                return true;
            }
        }

        const bool farPointerBranch =
            (instruction.mnemonic == ZYDIS_MNEMONIC_JMP || instruction.mnemonic == ZYDIS_MNEMONIC_CALL) &&
            instruction.operands.size() == 1 && instruction.operands[0].type == OperandType::Pointer;
        if(farPointerBranch)
            return EncodeFarBranch(options, instruction, result, error);
        if(instruction.mnemonic == ZYDIS_MNEMONIC_RET && instruction.forceFar)
            return EncodeFarReturn(options, instruction, result, error);
        if(instruction.mnemonic == ZYDIS_MNEMONIC_XBEGIN)
            return EncodeXbegin(options, instruction, result, error);
        if(instruction.forceImm64)
            return EncodeMovabs(options, instruction, result, error);

        // Memory size choices, in preference order.
        std::vector<size_t> memoryOperands;
        for(size_t i = 0; i < instruction.operands.size(); i++)
            if(instruction.operands[i].type == OperandType::Memory)
                memoryOperands.push_back(i);

        std::vector<std::vector<int>> sizeChoices;
        for(size_t m = 0; m < memoryOperands.size(); m++)
            sizeChoices.push_back(MemorySizeCandidates(options, instruction,
                                 instruction.operands[memoryOperands[m]]));

        // Addressing modes for memory operands.
        std::vector<std::vector<AbsMode>> modeChoices;
        for(size_t m = 0; m < memoryOperands.size(); m++)
        {
            const auto & mem = instruction.operands[memoryOperands[m]];
            std::vector<AbsMode> modes;
            if(mem.mem.absolute)
            {
                if(options.mode == Mode::X64)
                {
                    modes.push_back(AbsMode::Abs32);
                    modes.push_back(AbsMode::Rip);
                    modes.push_back(AbsMode::Abs64);
                }
                else
                    modes.push_back(AbsMode::Abs32);
            }
            else if(mem.mem.ripRelative)
                modes.push_back(AbsMode::RipGiven);
            else
                modes.push_back(AbsMode::None);
            modeChoices.push_back(modes);
        }

        const bool relativeBranch = IsRelativeBranch(instruction);
        const bool farIndirectBranch = instruction.forceFar &&
                                       (instruction.mnemonic == ZYDIS_MNEMONIC_JMP ||
                                        instruction.mnemonic == ZYDIS_MNEMONIC_CALL) &&
                                       !relativeBranch;
        std::vector<ZydisBranchWidth> branchWidths;
        if(farIndirectBranch)
        {
            branchWidths.push_back(ZYDIS_BRANCH_WIDTH_32);
            branchWidths.push_back(ZYDIS_BRANCH_WIDTH_16);
            if(options.mode == Mode::X64)
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_64);
        }
        else if(relativeBranch)
        {
            if(instruction.forceShort)
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_8);
            else if(instruction.forceNear)
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_32);
            else if(instruction.mnemonic == ZYDIS_MNEMONIC_XBEGIN)
            {
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_16);
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_32);
            }
            else
            {
                // Preference order matters: within a mode group the search
                // now stops at the first verified width. In 32-bit mode the
                // rel16 form (66 0F 8x disp16) is one byte shorter than
                // rel32, so it must be tried before rel32.
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_8);
                if(options.mode == Mode::X86)
                    branchWidths.push_back(ZYDIS_BRANCH_WIDTH_16);
                branchWidths.push_back(ZYDIS_BRANCH_WIDTH_32);
            }
        }
        else
            branchWidths.push_back(ZYDIS_BRANCH_WIDTH_NONE);

        // Prefix variants (rep and repe share the same byte).
        std::vector<ZydisInstructionAttributes> prefixVariants;
        prefixVariants.push_back(instruction.prefixes);
        if(instruction.sawRep && !instruction.sawRepne)
        {
            auto alt = (instruction.prefixes & ~ZYDIS_ATTRIB_HAS_REPE) | ZYDIS_ATTRIB_HAS_REPE;
            if(alt != prefixVariants[0])
                prefixVariants.push_back(alt);
            alt = (instruction.prefixes & ~ZYDIS_ATTRIB_HAS_REP) | ZYDIS_ATTRIB_HAS_REP;
            if(alt != prefixVariants[0] &&
                    (prefixVariants.size() < 2 || alt != prefixVariants[1]))
                prefixVariants.push_back(alt);
        }

        // Mask variants: an explicit mask, an implicit k0 (EVEX definitions
        // carry the mask as a separate visible operand), or no mask at all.
        struct MaskVariant
        {
            bool insert;
            ZydisRegister mask;
            bool zeroing;
        };
        std::vector<MaskVariant> maskVariants;
        if(instruction.anyMask)
            maskVariants.push_back({ true, instruction.mask, instruction.zeroing });
        else
        {
            maskVariants.push_back({ false, ZYDIS_REGISTER_K0, false });
            maskVariants.push_back({ true, ZYDIS_REGISTER_K0, false });
        }

        std::string lastReason;
        bool anyEncodeSucceeded = false;
        // Bound the total search effort. The failure path walks the full
        // cartesian product of memory-size candidates, addressing modes,
        // immediate wraps and decoration variants (22^3 size combinations
        // for three unsized memory operands alone, several ms per call);
        // the assemble dialog runs this on a validation thread per
        // keystroke, so the worst case must stay in the low milliseconds.
        // Every corpus/directed case needs orders of magnitude fewer
        // attempts than this budget.
        const int kMaxEncodeAttempts = 8192;
        int encodeAttempts = 0;

        bool hasImmediate = false;
        for(const auto & operand : instruction.operands)
            if(operand.type == OperandType::Immediate)
                hasImmediate = true;
        std::vector<unsigned> immWraps;
        if(hasImmediate && !relativeBranch && !farPointerBranch)
            immWraps = { 0, 32, 16, 8 };
        else
            immWraps = { 0 };

        const bool hasVectorFeatures =
            instruction.hasBroadcast ||
            instruction.rounding != ZYDIS_ROUNDING_MODE_NONE ||
            instruction.hasSae ||
            instruction.zeroing ||
            instruction.swizzle != ZYDIS_SWIZZLE_MODE_NONE ||
            instruction.conversion != ZYDIS_CONVERSION_MODE_NONE ||
            instruction.hasEvictionHint ||
            instruction.noFlags ||
            instruction.defaultFlags != 0;
        std::vector<bool> featureVariants;
        if(hasVectorFeatures)
        {
            // Features that only exist in MVEX (KNC) should be tried first
            // there, otherwise EVEX is the preferred encoding.
            const bool preferMvex =
                instruction.swizzle != ZYDIS_SWIZZLE_MODE_NONE ||
                instruction.conversion != ZYDIS_CONVERSION_MODE_NONE ||
                instruction.hasEvictionHint ||
                (instruction.rounding != ZYDIS_ROUNDING_MODE_NONE && !instruction.hasSae);
            featureVariants.push_back(preferMvex);
            featureVariants.push_back(!preferMvex);
        }
        else
            featureVariants.push_back(false);

        for(unsigned immWrap : immWraps)
        {
            std::vector<int> is4Variants = { -1 };
            if(!relativeBranch && instruction.operands.size() >= 4)
            {
                for(size_t i = 2; i < instruction.operands.size(); i++)
                    if(instruction.operands[i].type == OperandType::Register)
                        is4Variants.push_back((int)i);
            }

            std::vector<size_t> sizeIndex(memoryOperands.size(), 0);
            while(true)
            {
                std::vector<size_t> modeIndex(modeChoices.size(), 0);
                bool modesDone = false;
                while(!modesDone)
                {
                    // Within one (size, mode) group the variant loops are in
                    // preference order (no-mask first, shortest branch
                    // first, the non-is4 form first); variants in a group
                    // have the same encoded length, so once one verifies
                    // the rest of the group cannot win and is skipped.
                    // Other addressing modes are still tried afterwards and
                    // the shortest result across modes is kept, as before.
                    bool groupFound = false;
                    for(const auto & prefix : prefixVariants)
                    {
                        if(groupFound)
                            break;
                        for(const auto & mask : maskVariants)
                        {
                            if(groupFound)
                                break;
                            for(auto width : branchWidths)
                            {
                                if(groupFound)
                                    break;
                                for(bool mvexFeatures : featureVariants)
                                {
                                    if(groupFound)
                                        break;
                                    for(int is4 : is4Variants)
                                    {
                                        if(groupFound || encodeAttempts >= kMaxEncodeAttempts)
                                            break;
                                        encodeAttempts++;
                                        Plan plan;
                                        plan.prefixes = prefix;
                                        plan.insertMask = mask.insert;
                                        plan.mask = mask.mask;
                                        plan.zeroing = mask.zeroing;
                                        plan.branchWidth = width;
                                        plan.relativeBranch = relativeBranch && width != ZYDIS_BRANCH_WIDTH_NONE;
                                        plan.addressSizeHint = instruction.addressSizeHint;
                                        plan.immWrap = immWrap;
                                        plan.is4ParsedIndex = is4;
                                        plan.mvexFeatures = mvexFeatures;
                                        for(size_t m = 0; m < memoryOperands.size(); m++)
                                        {
                                            plan.memSizes.push_back(sizeChoices[m][sizeIndex[m]]);
                                            plan.memModes.push_back(modeChoices[m][modeIndex[m]]);
                                        }

                                        EncodeResult candidate;
                                        std::string reason;
                                        if(EncodePlan(options, instruction, plan, candidate, reason))
                                        {
                                            groupFound = true;
                                            anyEncodeSucceeded = true;
                                            if(result.length == 0 || candidate.length < result.length)
                                                result = candidate;
                                        }
                                        else
                                            lastReason = reason;
                                    }
                                }
                            }
                        }
                    }

                    if(encodeAttempts >= kMaxEncodeAttempts)
                    {
                        modesDone = true;
                    }
                    else
                    {
                        size_t m = 0;
                        for(; m < modeChoices.size(); m++)
                            if(++modeIndex[m] < modeChoices[m].size())
                                break;
                            else
                                modeIndex[m] = 0;
                        modesDone = m >= modeChoices.size();
                    }
                }

                if(result.length != 0 || encodeAttempts >= kMaxEncodeAttempts)
                    break;

                size_t m = 0;
                for(; m < sizeChoices.size(); m++)
                    if(++sizeIndex[m] < sizeChoices[m].size())
                        break;
                    else
                        sizeIndex[m] = 0;
                if(m >= sizeChoices.size())
                    break;
            }

            if(result.length != 0 || encodeAttempts >= kMaxEncodeAttempts)
                break;
        }

        if(result.length != 0)
            return true;

        if(!anyEncodeSucceeded)
        {
            error = "no encoding matches the operands";
            if(!lastReason.empty())
                error += " (" + lastReason + ")";
            if(encodeAttempts >= kMaxEncodeAttempts)
                error += "; search limit reached, specify operand sizes explicitly";
            else if(!memoryOperands.empty())
                error += "; specify the operand size, e.g. 'dword ptr [rax]'";
        }
        else
        {
            error = "internal verification failed";
            if(!lastReason.empty())
                error += " (" + lastReason + ")";
        }
        return false;
    }
}
