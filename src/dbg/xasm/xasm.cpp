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

            for(const auto & operand : instruction.operands)
            {
                if(operand.type == OperandType::Register)
                {
                    if(options.mode == Mode::X86)
                    {
                        unsigned w64 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, operand.reg);
                        unsigned w32 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, operand.reg);
                        if(w64 == 64 && w32 == 0)
                            return "register '" + registerName(operand.reg) +
                                   "' is not available in 32-bit mode";
                    }
                }
                else if(operand.type == OperandType::Memory)
                {
                    if(options.mode == Mode::X86 && operand.mem.ripRelative)
                        return "RIP-relative addressing is not available in 32-bit mode";
                    if(operand.mem.base != ZYDIS_REGISTER_NONE)
                    {
                        unsigned w64 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, operand.mem.base);
                        unsigned w32 = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, operand.mem.base);
                        if(options.mode == Mode::X86 && w64 == 64 && w32 == 0)
                            return "register '" + registerName(operand.mem.base) +
                                   "' is not available in 32-bit mode";
                    }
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
