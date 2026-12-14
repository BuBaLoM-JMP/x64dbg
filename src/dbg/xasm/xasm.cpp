/**
 @file xasm.cpp

 @brief Public entry point of the xasm assembler.
*/

#include "xasm_internal.h"

#include <cstdio>
#include <cstring>

namespace xasm
{
    namespace
    {
        void SetError(char* error, size_t errorSize, const std::string & text)
        {
            if(!error || errorSize == 0)
                return;
            snprintf(error, errorSize, "%s", text.c_str());
        }

        // Returns an empty string when all registers are valid for the mode.
        std::string ValidateMode(const Options & options, const Instruction & instruction)
        {
            const auto registerName = [](ZydisRegister reg) -> std::string
            {
                const char* name = ZydisRegisterGetString(reg);
                return name ? name : "?";
            };

            // Registers that only exist in 64-bit mode: r8-r15 in every width
            // (the width lookup alone reports 32 for R8D in legacy mode) and
            // the 64-bit forms rax-r15 (width 0 in legacy mode).
            const auto unavailableIn32Bit = [](ZydisRegister reg) -> bool
            {
                switch(ZydisRegisterGetClass(reg))
                {
                case ZYDIS_REGCLASS_GPR8:
                case ZYDIS_REGCLASS_GPR16:
                case ZYDIS_REGCLASS_GPR32:
                case ZYDIS_REGCLASS_GPR64:
                    break;
                default:
                    return false;
                }
                if(ZydisRegisterGetId(reg) >= 8)
                    return true;
                unsigned w64 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, reg);
                unsigned w32 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, reg);
                return w64 == 64 && w32 == 0;
            };

            const auto checkRegister = [&](ZydisRegister reg) -> std::string
            {
                if(options.mode == Mode::X86 && reg != ZYDIS_REGISTER_NONE &&
                        unavailableIn32Bit(reg))
                    return "register '" + registerName(reg) +
                           "' is not available in 32-bit mode";
                return std::string();
            };

            for(const auto & operand : instruction.operands)
            {
                if(operand.type == OperandType::Register)
                {
                    std::string error = checkRegister(operand.reg);
                    if(!error.empty())
                        return error;
                }
                else if(operand.type == OperandType::Memory)
                {
                    if(options.mode == Mode::X86 && operand.mem.ripRelative)
                        return "RIP-relative addressing is not available in 32-bit mode";
                    std::string error = checkRegister(operand.mem.base);
                    if(!error.empty())
                        return error;
                    error = checkRegister(operand.mem.index);
                    if(!error.empty())
                        return error;
                }
                if(operand.zeroing && !operand.hasMask)
                    return "zeroing '{z}' requires a mask register";
            }
            return std::string();
        }
    }

    bool Assemble(const Options & options, const char* text, EncodeResult* result,
                  char* error, size_t errorSize)
    {
        if(!result)
            return false;
        if(!text || !*text)
        {
            SetError(error, errorSize, "empty instruction");
            return false;
        }

        Instruction instruction;
        std::string parseError;
        if(!ParseInstruction(options, text, instruction, parseError))
        {
            SetError(error, errorSize, parseError);
            return false;
        }

        std::string modeError = ValidateMode(options, instruction);
        if(!modeError.empty())
        {
            SetError(error, errorSize, modeError);
            return false;
        }

        EncodeResult encoded;
        std::string encodeError;
        if(!EncodeInstruction(options, instruction, encoded, encodeError))
        {
            SetError(error, errorSize, encodeError);
            return false;
        }

        *result = encoded;
        if(error && errorSize)
            error[0] = '\0';
        return true;
    }
}
