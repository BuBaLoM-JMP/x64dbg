/**
 @file xasm.h

 @brief xasm: a tolerant, self-verifying x86/x86-64 assembler front-end.

 The engine parses Intel-syntax text, builds a Zydis encoder request and
 verifies every result by decoding it again. It never returns bytes that do
 not decode back to the requested instruction.

 Copyright (C) 2026 x64dbg fork contributors.
*/

#ifndef _XASM_H
#define _XASM_H

#include <cstddef>
#include <cstdint>

namespace xasm
{
    enum class Mode
    {
        X86,
        X64
    };

    // Resolves an identifier that is not a register or a number (debugger
    // symbol, expression, module:function, ...). Must return true and write the
    // value on success.
    using Resolver = bool(*)(const char* text, void* userData, uint64_t* value);

    struct Options
    {
        Mode mode = Mode::X64;
        // Address of the instruction. Relative branches and RIP-relative
        // memory operands are resolved against it.
        uint64_t address = 0;
        Resolver resolver = nullptr;
        void* userData = nullptr;
    };

    struct EncodeResult
    {
        uint8_t bytes[15] = {};
        uint8_t length = 0;
    };

    /**
     @brief Assemble a single instruction.

     @param options  Machine mode, runtime address and the symbol resolver.
     @param text     Intel-syntax instruction text (NUL terminated).
     @param result   Receives the encoded instruction on success.
     @param error    Optional buffer for a human readable error message.
     @param errorSize Size of \p error in bytes.

     @return true on success.
    */
    bool Assemble(const Options & options, const char* text, EncodeResult* result,
                  char* error = nullptr, size_t errorSize = 0);

    // True if \p text names a mnemonic known to the engine (aliases included).
    bool IsMnemonic(const char* text);

    // Number of known mnemonics (canonical names plus aliases).
    size_t MnemonicCount();

    // Name of the i-th known mnemonic (canonical names first, then aliases).
    const char* MnemonicName(size_t index);
}

#endif // _XASM_H
