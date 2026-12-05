/**
 @file xasm_internal.h

 @brief Internal data structures shared by the xasm parser, tables and encoder.
*/

#ifndef _XASM_INTERNAL_H
#define _XASM_INTERNAL_H

#include "xasm.h"

#include <Zydis/Zydis.h>

#include <string>
#include <vector>

namespace xasm
{
    struct MemoryOperand
    {
        ZydisRegister base = ZYDIS_REGISTER_NONE;
        ZydisRegister index = ZYDIS_REGISTER_NONE;
        ZydisRegister segment = ZYDIS_REGISTER_NONE;
        uint8_t scale = 1;          // 1, 2, 4 or 8 (meaningful when index != NONE)
        int64_t displacement = 0;
        int size = 0;               // operand size in bytes, 0 = unspecified
        bool absolute = false;      // no registers: displacement is an address
        bool ripRelative = false;   // explicit [rip +/- disp]
        bool hasDisplacement = false;
    };

    enum class OperandType
    {
        Register,
        Memory,
        Immediate,
        Pointer
    };

    struct Operand
    {
        OperandType type = OperandType::Immediate;

        ZydisRegister reg = ZYDIS_REGISTER_NONE;
        MemoryOperand mem;

        uint64_t imm = 0;
        uint16_t ptrSegment = 0;
        uint32_t ptrOffset = 0;

        // EVEX decorations attached to this operand (mask/zeroing on the
        // destination, broadcast on a memory source).
        bool hasMask = false;
        ZydisRegister mask = ZYDIS_REGISTER_K0;
        bool zeroing = false;
        bool broadcast = false;
        ZydisBroadcastMode broadcastMode = ZYDIS_BROADCAST_MODE_NONE;

        // Instruction level decorations (rounding/SAE) are usually printed
        // after the last operand.
        bool sae = false;
        ZydisRoundingMode rounding = ZYDIS_ROUNDING_MODE_NONE;

        bool sizeExplicit = false;
        bool hintShort = false;
        bool hintNear = false;
        bool hintFar = false;
        bool evictionHint = false;
        ZydisSwizzleMode swizzle = ZYDIS_SWIZZLE_MODE_NONE;
        ZydisConversionMode conversion = ZYDIS_CONVERSION_MODE_NONE;
        std::string text;
    };

    struct Instruction
    {
        ZydisMnemonic mnemonic = ZYDIS_MNEMONIC_INVALID;
        ZydisInstructionAttributes prefixes = 0;
        std::vector<Operand> operands;

        bool sawRep = false;
        bool sawRepne = false;
        bool forceShort = false;    // explicit "short" branch hint
        bool forceNear = false;     // explicit "near" branch hint
        bool forceFar = false;      // ret far / retf
        bool forceImm64 = false;    // movabs: force the moffs/imm64 form
        bool hasBroadcast = false;
        bool hasSae = false;
        bool hasEvictionHint = false;
        bool noFlags = false;            // APX {nf}
        uint8_t defaultFlags = 0;        // APX {dfv=...}
        ZydisSwizzleMode swizzle = ZYDIS_SWIZZLE_MODE_NONE;
        ZydisConversionMode conversion = ZYDIS_CONVERSION_MODE_NONE;
        ZydisRoundingMode rounding = ZYDIS_ROUNDING_MODE_NONE;
        ZydisOperandSizeHint operandSizeHint = ZYDIS_OPERAND_SIZE_HINT_NONE;
        ZydisAddressSizeHint addressSizeHint = ZYDIS_ADDRESS_SIZE_HINT_NONE;

        bool anyMask = false;
        ZydisRegister mask = ZYDIS_REGISTER_K0;
        bool zeroing = false;

        // Text of each top-level operand, for diagnostics.
        std::vector<std::string> operandText;
    };

    // ---------------------------------------------------------------------
    // Tables (xasm_tables.cpp)
    // ---------------------------------------------------------------------

    // Returns ZYDIS_MNEMONIC_INVALID when the name is unknown. Case-insensitive.
    ZydisMnemonic FindMnemonic(const std::string & name);

    // Returns ZYDIS_REGISTER_NONE when the name is unknown. Handles st(0) style.
    ZydisRegister FindRegister(const std::string & name);

    // Case-insensitive lookup of a data size keyword ("dword" -> 4). Returns 0
    // for an unknown keyword. "ptr" returns 0 as well.
    int FindSize(const std::string & name);

    // Returns true and fills the attribute for a prefix keyword (lock, rep,
    // bnd, notrack, ...). Does not handle data16/addr16.
    bool FindPrefix(const std::string & name, ZydisInstructionAttributes & attr);

    // True for "rep"/"repe"/"repz"/"repne"/"repnz".
    bool IsRepName(const std::string & name);

    // Closest mnemonic/register name for "did you mean" hints. Empty when
    // nothing is close enough.
    std::string SuggestMnemonic(const std::string & name);
    std::string SuggestRegister(const std::string & name);
    std::string SuggestSize(const std::string & name);

    // True if both mnemonics encode the same instruction (jz/je, setz/sete, ...).
    bool EquivalentMnemonic(ZydisMnemonic a, ZydisMnemonic b);

    // ---------------------------------------------------------------------
    // Parser (xasm_parser.cpp)
    // ---------------------------------------------------------------------

    // Parses \p text into an instruction. Returns false and fills \p error on
    // failure. If \p allowImplicitComma is set and the text has no comma, the
    // parser retries with whitespace separated operands (mov rax 23443).
    bool ParseInstruction(const Options & options, const std::string & text,
                          Instruction & instruction, std::string & error);

    // ---------------------------------------------------------------------
    // Encoder (xasm_encoder.cpp)
    // ---------------------------------------------------------------------

    // Encodes a parsed instruction and verifies the result by decoding it.
    bool EncodeInstruction(const Options & options, const Instruction & instruction,
                           EncodeResult & result, std::string & error);

    // ---------------------------------------------------------------------
    // Helpers (xasm_parser.cpp)
    // ---------------------------------------------------------------------
    std::string ToLower(const std::string & s);
    std::string Trim(const std::string & s);
    void ReplaceAll(std::string & s, const std::string & from, const std::string & to);
    size_t EditDistance(const std::string & a, const std::string & b, size_t limit);
    bool StartsWithNoCase(const std::string & s, const char* prefix);
}

#endif // _XASM_INTERNAL_H
