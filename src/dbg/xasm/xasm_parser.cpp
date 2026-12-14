/**
 @file xasm_parser.cpp

 @brief Tolerant Intel-syntax parser for xasm.

 The parser works on one operand string at a time with its own cursor, so the
 same expression code is used for whole instructions and for sub-operands.

 Grammar:
   instruction := prefix* mnemonic (operand (',' operand)*)?
   prefix      := lock | rep | repe | repz | repne | repnz | xacquire |
                  xrelease | bnd | notrack | data16 | data32 | addr16 | addr32
   operand     := ['short'|'near'|'far'] [size ['ptr']] [segment ':'] mem
                | [size ['ptr']] register decorator*
                | ['offset'] immediate
                | segment? imm ':' imm            (far pointer)
   mem         := '[' address ']' decorator*
   decorator   := '{' ('k0'..'k7' | 'z' | '1toN' | 'sae' | 'rn-sae' | ...) '}'
*/

#include "xasm_internal.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace xasm
{
    // ---------------------------------------------------------------------
    // Small string helpers
    // ---------------------------------------------------------------------

    std::string ToLower(const std::string & s)
    {
        std::string result = s;
        for(auto & c : result)
            c = (char)std::tolower((unsigned char)c);
        return result;
    }

    std::string Trim(const std::string & s)
    {
        size_t first = 0;
        while(first < s.size() && std::isspace((unsigned char)s[first]))
            first++;
        size_t last = s.size();
        while(last > first && std::isspace((unsigned char)s[last - 1]))
            last--;
        return s.substr(first, last - first);
    }

    void ReplaceAll(std::string & s, const std::string & from, const std::string & to)
    {
        if(from.empty())
            return;
        size_t pos = 0;
        while((pos = s.find(from, pos)) != std::string::npos)
        {
            s.replace(pos, from.size(), to);
            pos += to.size();
        }
    }

    bool StartsWithNoCase(const std::string & s, const char* prefix)
    {
        size_t i = 0;
        for(; prefix[i]; i++)
        {
            if(i >= s.size())
                return false;
            if(std::tolower((unsigned char)s[i]) != std::tolower((unsigned char)prefix[i]))
                return false;
        }
        return true;
    }

    size_t EditDistance(const std::string & a, const std::string & b, size_t limit)
    {
        const size_t n = a.size();
        const size_t m = b.size();
        if(n > m + limit || m > n + limit)
            return limit + 1;
        // Suggestion scans run over thousands of names on the error path;
        // keep the three DP rows on the stack for the common short-string
        // case instead of allocating three vectors per candidate.
        size_t stackRows[3 * 64];
        std::vector<size_t> heapRows;
        size_t* rows = stackRows;
        if(m + 1 > 64)
        {
            heapRows.resize(3 * (m + 1));
            rows = heapRows.data();
        }
        size_t* prev2Data = rows;
        size_t* prevData = rows + (m + 1);
        size_t* curData = rows + 2 * (m + 1);
        struct Row
        {
            size_t* data;
            size_t & operator[](size_t i) { return data[i]; }
            size_t operator[](size_t i) const { return data[i]; }
        };
        Row prev2{ prev2Data };
        Row prev{ prevData };
        Row cur{ curData };
        for(size_t j = 0; j <= m; j++)
            prev[j] = j;
        for(size_t i = 1; i <= n; i++)
        {
            cur[0] = i;
            size_t rowMin = cur[0];
            for(size_t j = 1; j <= m; j++)
            {
                const size_t cost = a[i - 1] == b[j - 1] ? 0 : 1;
                size_t value = std::min(std::min(prev[j] + 1, cur[j - 1] + 1), prev[j - 1] + cost);
                if(i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                    value = std::min(value, prev2[j - 2] + 1);
                cur[j] = value;
                rowMin = std::min(rowMin, value);
            }
            if(rowMin > limit)
                return limit + 1;
            std::swap(prev2, prev);
            std::swap(prev, cur);
        }
        return prev[m];
    }

    namespace
    {
        bool IsIdentStart(char c)
        {
            return std::isalpha((unsigned char)c) || c == '_' || c == '.' ||
                   c == '@' || c == '?' || c == '$' || c == '<' || c == '>' ||
                   c == '\\';
        }

        bool IsIdentChar(char c)
        {
            return std::isalnum((unsigned char)c) || c == '_' || c == '.' ||
                   c == '@' || c == '?' || c == '$' || c == '<' || c == '>' ||
                   c == '\\';
        }

        bool IsSymbolChar(char c)
        {
            return IsIdentChar(c) || c == ':';
        }

        struct Linear
        {
            bool hasBase = false;
            ZydisRegister base = ZYDIS_REGISTER_NONE;
            bool hasIndex = false;
            ZydisRegister index = ZYDIS_REGISTER_NONE;
            uint8_t scale = 1;
            bool hasDisp = false;
            int64_t disp = 0;

            bool hasRegister() const
            {
                return hasBase || hasIndex;
            }
        };

        // A cursor over one operand/expression string.
        class Cursor
        {
        public:
            Cursor(const std::string & text, size_t pos = 0) : mText(text), mPos(pos) {}

            bool AtEnd() const { return mPos >= mText.size(); }
            char Peek(size_t ahead = 0) const
            {
                return mPos + ahead < mText.size() ? mText[mPos + ahead] : '\0';
            }
            void SkipSpaces()
            {
                while(!AtEnd() && std::isspace((unsigned char)mText[mPos]))
                    mPos++;
            }
            bool Consume(char c)
            {
                if(Peek() == c)
                {
                    mPos++;
                    return true;
                }
                return false;
            }
            bool ConsumeNoCase(const char* word)
            {
                size_t len = std::strlen(word);
                if(mPos + len > mText.size())
                    return false;
                for(size_t i = 0; i < len; i++)
                    if(std::tolower((unsigned char)mText[mPos + i]) != std::tolower((unsigned char)word[i]))
                        return false;
                if(mPos + len < mText.size() && IsIdentChar(mText[mPos + len]))
                    return false;
                mPos += len;
                return true;
            }
            std::string ReadWord()
            {
                size_t start = mPos;
                while(!AtEnd() && IsIdentChar(mText[mPos]))
                    mPos++;
                return mText.substr(start, mPos - start);
            }
            // Symbols may contain ':' (module:function). A ':' is only part of
            // the symbol when an identifier follows it.
            std::string ReadSymbol()
            {
                size_t start = mPos;
                while(!AtEnd())
                {
                    char c = mText[mPos];
                    if(IsIdentChar(c))
                    {
                        mPos++;
                        continue;
                    }
                    if(c == ':' && mPos + 1 < mText.size() && IsIdentStart(mText[mPos + 1]))
                    {
                        mPos += 2;
                        continue;
                    }
                    break;
                }
                return mText.substr(start, mPos - start);
            }
            const std::string & Text() const { return mText; }
            size_t Pos() const { return mPos; }
            void SetPos(size_t pos) { mPos = pos; }
            char operator[](size_t index) const
            {
                return index < mText.size() ? mText[index] : '\0';
            }

        private:
            const std::string & mText;
            size_t mPos;
        };

        struct ParseFailure
        {
            std::string message;
            size_t position;
        };

        // Parses numbers (0x/0b/0o and MASM suffixes), character literals and
        // arithmetic expressions. Symbols are resolved through the callback.
        class ExprParser
        {
            // Bounds recursive descent on adversarial input ("((((...1" or
            // "------1" from the command bar must produce an error, not a
            // stack overflow that takes the debugger down).
            static const int kMaxDepth = 128;

            struct DepthGuard
            {
                int & depth;
                ~DepthGuard() { depth--; }
            };

            bool ParseBaseChecked(const std::string & token, int base, uint64_t & value)
            {
                uint64_t result = 0;
                for(char c : token)
                {
                    unsigned digit = (c >= '0' && c <= '9') ? (unsigned)(c - '0') :
                                     (unsigned)(c - 'a' + 10);
                    if(result > (UINT64_MAX - digit) / (uint64_t)base)
                    {
                        mNumberOverflow = true;
                        return false;
                    }
                    result = result * (uint64_t)base + digit;
                }
                value = result;
                return true;
            }

        public:
            ExprParser(const Options & options, Cursor & cursor, ParseFailure & failure)
                : mOptions(options), mCursor(cursor), mFailure(failure)
            {
            }

            bool ParseImmediate(uint64_t & value)
            {
                return ParseOr(value);
            }

            bool ParseLinear(Linear & value, ZydisRegister & segment)
            {
                segment = ZYDIS_REGISTER_NONE;
                mCursor.SkipSpaces();
                // Segment override inside the brackets: [fs:0x30].
                if(IsIdentStart(mCursor.Peek()))
                {
                    size_t save = mCursor.Pos();
                    std::string word = ToLower(mCursor.ReadWord());
                    if((word == "cs" || word == "ds" || word == "es" || word == "fs" ||
                            word == "gs" || word == "ss") && mCursor.Consume(':'))
                    {
                        segment = FindRegister(word);
                    }
                    else
                    {
                        mCursor.SetPos(save);
                    }
                }
                return ParseLinearAdd(value);
            }

        private:
            bool Fail(const std::string & message)
            {
                mFailure.message = message;
                mFailure.position = mCursor.Pos();
                return false;
            }

            bool ParseNumber(uint64_t & value)
            {
                mNumberOverflow = false;
                const size_t start = mCursor.Pos();
                if(!std::isdigit((unsigned char)mCursor.Peek()))
                    return false;

                if(mCursor.Peek() == '0' && start + 1 < mCursor.Text().size())
                {
                    char prefix = (char)std::tolower((unsigned char)mCursor.Peek(1));
                    if(prefix == 'x' || prefix == 'b' || prefix == 'o')
                    {
                        mCursor.SetPos(start + 2);
                        uint64_t result = 0;
                        unsigned base = prefix == 'x' ? 16 : (prefix == 'b' ? 2 : 8);
                        size_t digits = 0;
                        while(!mCursor.AtEnd())
                        {
                            char raw = mCursor.Peek();
                            if(raw == '_')
                            {
                                mCursor.SetPos(mCursor.Pos() + 1);
                                continue;
                            }
                            char c = (char)std::tolower((unsigned char)raw);
                            int digit = -1;
                            if(c >= '0' && c <= '9')
                                digit = c - '0';
                            else if(c >= 'a' && c <= 'f')
                                digit = c - 'a' + 10;
                            if(digit < 0 || (unsigned)digit >= base)
                                break;
                            if(result > (UINT64_MAX - (uint64_t)digit) / base)
                            {
                                // An extra hex digit silently wrapping to a
                                // different immediate is exactly the kind of
                                // wrong-bytes bug the encoder verification
                                // cannot catch (the wrapped value matches).
                                mNumberOverflow = true;
                                return false;
                            }
                            result = result * base + (uint64_t)digit;
                            mCursor.SetPos(mCursor.Pos() + 1);
                            digits++;
                        }
                        if(!digits)
                        {
                            mCursor.SetPos(start);
                            return false;
                        }
                        value = result;
                        return true;
                    }
                }

                // Plain numeric token with an optional MASM suffix. The token
                // is read as a whole first so "5B93h" is not mistaken for the
                // binary suffix of "5".
                size_t tokenEnd = start;
                while(tokenEnd < mCursor.Text().size() &&
                        (std::isalnum((unsigned char)mCursor[tokenEnd]) || mCursor[tokenEnd] == '_'))
                    tokenEnd++;
                if(tokenEnd == start)
                    return false;
                std::string token = ToLower(mCursor.Text().substr(start, tokenEnd - start));
                token.erase(std::remove(token.begin(), token.end(), '_'), token.end());
                mCursor.SetPos(tokenEnd);

                auto allDigits = [&](const std::string & value, int base) -> bool
                {
                    if(value.empty())
                        return false;
                    for(char c : value)
                    {
                        int digit = (c >= '0' && c <= '9') ? c - '0' :
                                    (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
                        if(digit < 0 || digit >= base)
                            return false;
                    }
                    return true;
                };

                if(token.size() > 1 && token.back() == 'h' &&
                        allDigits(token.substr(0, token.size() - 1), 16))
                {
                    return ParseBaseChecked(token.substr(0, token.size() - 1), 16, value);
                }
                if(token.size() > 1 && token.back() == 'b' &&
                        allDigits(token.substr(0, token.size() - 1), 2))
                {
                    return ParseBaseChecked(token.substr(0, token.size() - 1), 2, value);
                }
                if(token.size() > 1 && (token.back() == 'o' || token.back() == 'q') &&
                        allDigits(token.substr(0, token.size() - 1), 8))
                {
                    return ParseBaseChecked(token.substr(0, token.size() - 1), 8, value);
                }
                if(token.size() > 1 && (token.back() == 'd' || token.back() == 't') &&
                        allDigits(token.substr(0, token.size() - 1), 10))
                {
                    token.pop_back();
                }
                if(!allDigits(token, 10))
                {
                    mCursor.SetPos(start);
                    return false;
                }
                return ParseBaseChecked(token, 10, value);
            }

            bool ParseCharLiteral(uint64_t & value)
            {
                if(mCursor.Peek() != '\'')
                    return false;
                size_t start = mCursor.Pos();
                mCursor.SetPos(start + 1);
                uint64_t result = 0;
                unsigned count = 0;
                while(!mCursor.AtEnd() && mCursor.Peek() != '\'')
                {
                    uint64_t c = (uint8_t)mCursor.Peek();
                    mCursor.SetPos(mCursor.Pos() + 1);
                    if(c == '\\' && !mCursor.AtEnd())
                    {
                        char esc = (char)std::tolower((unsigned char)mCursor.Peek());
                        mCursor.SetPos(mCursor.Pos() + 1);
                        switch(esc)
                        {
                        case 'n': c = '\n'; break;
                        case 'r': c = '\r'; break;
                        case 't': c = '\t'; break;
                        case '0': c = 0; break;
                        case '\\': c = '\\'; break;
                        case '\'': c = '\''; break;
                        case 'x':
                        {
                            uint64_t hex = 0;
                            unsigned digits = 0;
                            while(!mCursor.AtEnd() && std::isxdigit((unsigned char)mCursor.Peek()) && digits < 4)
                            {
                                char h = (char)std::tolower((unsigned char)mCursor.Peek());
                                hex = hex * 16 + (uint64_t)((h <= '9') ? h - '0' : h - 'a' + 10);
                                mCursor.SetPos(mCursor.Pos() + 1);
                                digits++;
                            }
                            c = hex;
                            break;
                        }
                        default: break;
                        }
                    }
                    result |= c << (8 * count);
                    count++;
                    if(count >= 8)
                        break;
                }
                if(!mCursor.Consume('\''))
                {
                    mCursor.SetPos(start);
                    return false;
                }
                value = result;
                return true;
            }

            bool ResolveSymbol(const std::string & name, uint64_t & value)
            {
                if(name == "$")
                {
                    value = mOptions.address;
                    return true;
                }
                if(!mOptions.resolver)
                    return false;
                return mOptions.resolver(name.c_str(), mOptions.userData, &value);
            }

            bool ParseUnary(uint64_t & value)
            {
                if(++mDepth > kMaxDepth)
                {
                    mDepth--;
                    return Fail("expression is nested too deeply");
                }
                DepthGuard guard{ mDepth };
                mCursor.SkipSpaces();
                if(mCursor.Consume('+'))
                    return ParseUnary(value);
                if(mCursor.Consume('-'))
                {
                    if(!ParseUnary(value))
                        return false;
                    value = 0 - value;
                    return true;
                }
                if(mCursor.Consume('~'))
                {
                    if(!ParseUnary(value))
                        return false;
                    value = ~value;
                    return true;
                }
                if(mCursor.Consume('!'))
                {
                    if(!ParseUnary(value))
                        return false;
                    value = value == 0 ? 1 : 0;
                    return true;
                }
                if(mCursor.Consume('('))
                {
                    if(!ParseImmediate(value))
                        return false;
                    mCursor.SkipSpaces();
                    if(!mCursor.Consume(')'))
                        return Fail("missing ')' in expression");
                    return true;
                }

                uint64_t number = 0;
                if(ParseNumber(number) || ParseCharLiteral(number))
                {
                    value = number;
                    return true;
                }
                if(mNumberOverflow)
                    return Fail("number is too large");

                if(IsIdentStart(mCursor.Peek()))
                {
                    std::string word = mCursor.ReadSymbol();
                    if(FindRegister(word) != ZYDIS_REGISTER_NONE)
                        return Fail("register '" + word + "' cannot be used here");
                    if(word == "$")
                    {
                        value = mOptions.address;
                        return true;
                    }
                    if(ResolveSymbol(word, number))
                    {
                        value = number;
                        return true;
                    }
                    std::string suggestion = SuggestMnemonic(word);
                    std::string message = "unknown symbol '" + word + "'";
                    if(!suggestion.empty())
                        message += " (did you mean '" + suggestion + "'?)";
                    return Fail(message);
                }
                return Fail("expected a number or symbol");
            }

            bool ParseMul(uint64_t & value)
            {
                if(!ParseUnary(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Consume('*'))
                    {
                        uint64_t rhs;
                        if(!ParseUnary(rhs))
                            return false;
                        value *= rhs;
                    }
                    else if(mCursor.Consume('/'))
                    {
                        uint64_t rhs;
                        if(!ParseUnary(rhs))
                            return false;
                        if(rhs == 0)
                            return Fail("division by zero");
                        value /= rhs;
                    }
                    else if(mCursor.Consume('%'))
                    {
                        uint64_t rhs;
                        if(!ParseUnary(rhs))
                            return false;
                        if(rhs == 0)
                            return Fail("division by zero");
                        value %= rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseAdd(uint64_t & value)
            {
                if(!ParseMul(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Consume('+'))
                    {
                        uint64_t rhs;
                        if(!ParseMul(rhs))
                            return false;
                        value += rhs;
                    }
                    else if(mCursor.Consume('-'))
                    {
                        uint64_t rhs;
                        if(!ParseMul(rhs))
                            return false;
                        value -= rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseShift(uint64_t & value)
            {
                if(!ParseAdd(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Peek() == '<' && mCursor.Peek(1) == '<')
                    {
                        mCursor.SetPos(mCursor.Pos() + 2);
                        uint64_t rhs;
                        if(!ParseAdd(rhs))
                            return false;
                        // Masking the count (& 63) silently turns 1<<64
                        // into 1; a wide shift of a 64-bit value is 0.
                        value = rhs >= 64 ? 0 : value << rhs;
                    }
                    else if(mCursor.Peek() == '>' && mCursor.Peek(1) == '>')
                    {
                        mCursor.SetPos(mCursor.Pos() + 2);
                        uint64_t rhs;
                        if(!ParseAdd(rhs))
                            return false;
                        value = rhs >= 64 ? 0 : value >> rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseAnd(uint64_t & value)
            {
                if(!ParseShift(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Peek() == '&' && mCursor.Peek(1) != '&')
                    {
                        mCursor.SetPos(mCursor.Pos() + 1);
                        uint64_t rhs;
                        if(!ParseShift(rhs))
                            return false;
                        value &= rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseXor(uint64_t & value)
            {
                if(!ParseAnd(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Consume('^'))
                    {
                        uint64_t rhs;
                        if(!ParseAnd(rhs))
                            return false;
                        value ^= rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseOr(uint64_t & value)
            {
                if(!ParseXor(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    if(mCursor.Peek() == '|' && mCursor.Peek(1) != '|')
                    {
                        mCursor.SetPos(mCursor.Pos() + 1);
                        uint64_t rhs;
                        if(!ParseXor(rhs))
                            return false;
                        value |= rhs;
                    }
                    else break;
                }
                return true;
            }

            bool ParseLinearFactor(Linear & value)
            {
                if(++mLinearDepth > kMaxDepth)
                {
                    mLinearDepth--;
                    return Fail("address expression is nested too deeply");
                }
                DepthGuard guard{ mLinearDepth };
                mCursor.SkipSpaces();
                if(mCursor.Consume('('))
                {
                    if(!ParseLinearAdd(value))
                        return false;
                    mCursor.SkipSpaces();
                    if(!mCursor.Consume(')'))
                        return Fail("missing ')' in address expression");
                    return true;
                }
                uint64_t number = 0;
                if(ParseNumber(number))
                {
                    value.hasDisp = true;
                    value.disp = (int64_t)number;
                    return true;
                }
                if(mNumberOverflow)
                    return Fail("number is too large");
                if(IsIdentStart(mCursor.Peek()))
                {
                    std::string word = mCursor.ReadSymbol();
                    ZydisRegister reg = FindRegister(word);
                    if(reg != ZYDIS_REGISTER_NONE)
                    {
                        value.hasBase = true;
                        value.base = reg;
                        return true;
                    }
                    if(word == "$")
                    {
                        value.hasDisp = true;
                        value.disp = (int64_t)mOptions.address;
                        return true;
                    }
                    if(ResolveSymbol(word, number))
                    {
                        value.hasDisp = true;
                        value.disp = (int64_t)number;
                        return true;
                    }
                    std::string suggestion = SuggestRegister(word);
                    std::string message = "unknown register or symbol '" + word + "'";
                    if(!suggestion.empty())
                        message += " (did you mean '" + suggestion + "'?)";
                    return Fail(message);
                }
                return Fail("expected a register, number or symbol in the address");
            }

            // Returns nullptr on success, otherwise a failure reason.
            static const char* MultiplyLinear(Linear & value, uint64_t multiplier)
            {
                if(multiplier == 0)
                {
                    value = Linear();
                    return nullptr;
                }
                if(value.hasDisp)
                    value.disp = (int64_t)((uint64_t)value.disp * multiplier);
                if(value.hasBase && value.hasIndex)
                    return "cannot multiply a compound address expression";
                if(value.hasBase)
                {
                    value.hasIndex = true;
                    value.index = value.base;
                    value.hasBase = false;
                    value.scale = 1;
                }
                if(value.hasIndex)
                {
                    // Scales compose: (rax*2)*4 is rax*8, not rax*4.
                    uint64_t scale = (uint64_t)value.scale * multiplier;
                    if(scale != 1 && scale != 2 && scale != 4 && scale != 8)
                        return "address scale must be 1, 2, 4 or 8";
                    value.scale = (uint8_t)scale;
                }
                return nullptr;
            }

            bool ParseLinearTerm(Linear & value)
            {
                if(!ParseLinearFactor(value))
                    return false;
                mCursor.SkipSpaces();
                if(mCursor.Consume('*'))
                {
                    Linear rhs;
                    if(!ParseLinearFactor(rhs))
                        return false;
                    if(rhs.hasRegister())
                        return Fail("cannot multiply two registers in an address");
                    if(const char* why = MultiplyLinear(value, (uint64_t)rhs.disp))
                        return Fail(why);
                }
                return true;
            }

            // Returns nullptr on success, otherwise a failure reason.
            // Only the displacement can be subtracted; "[rax-rbx]" used to
            // silently encode as "[rax+rbx]".
            static const char* MergeLinear(Linear & target, const Linear & source, bool subtract)
            {
                if(subtract && source.hasRegister())
                    return "cannot subtract a register in an address expression";
                if(source.hasBase)
                {
                    if(!target.hasBase)
                    {
                        target.hasBase = true;
                        target.base = source.base;
                    }
                    else if(!target.hasIndex)
                    {
                        target.hasIndex = true;
                        target.index = source.base;
                        target.scale = 1;
                    }
                    else return "too many registers in an address";
                }
                if(source.hasIndex)
                {
                    if(!target.hasIndex)
                    {
                        target.hasIndex = true;
                        target.index = source.index;
                        target.scale = source.scale;
                    }
                    else return "too many registers in an address";
                }
                if(source.hasDisp)
                {
                    target.hasDisp = true;
                    target.disp += subtract ? -source.disp : source.disp;
                }
                return nullptr;
            }

            bool ParseLinearAdd(Linear & value)
            {
                value = Linear();
                if(!ParseLinearTerm(value))
                    return false;
                while(true)
                {
                    mCursor.SkipSpaces();
                    bool subtract;
                    if(mCursor.Consume('+'))
                        subtract = false;
                    else if(mCursor.Consume('-'))
                        subtract = true;
                    else break;
                    Linear rhs;
                    if(!ParseLinearTerm(rhs))
                        return false;
                    if(const char* why = MergeLinear(value, rhs, subtract))
                        return Fail(why);
                }
                return true;
            }

            const Options & mOptions;
            Cursor & mCursor;
            ParseFailure & mFailure;
            int mDepth = 0;
            int mLinearDepth = 0;
            bool mNumberOverflow = false;
        };

        bool IsSegmentName(const std::string & word)
        {
            std::string lower = ToLower(word);
            return lower == "cs" || lower == "ds" || lower == "es" || lower == "fs" ||
                   lower == "gs" || lower == "ss";
        }

        bool ParseDecorators(Cursor & cursor, Operand & operand, ParseFailure & failure)
        {
            while(true)
            {
                size_t save = cursor.Pos();
                cursor.SkipSpaces();
                if(cursor.Peek() != '{')
                {
                    cursor.SetPos(save);
                    return true;
                }
                size_t open = cursor.Pos();
                cursor.SetPos(open + 1);
                std::string inner;
                while(!cursor.AtEnd() && cursor.Peek() != '}')
                {
                    inner.push_back(cursor.Peek());
                    cursor.SetPos(cursor.Pos() + 1);
                }
                if(!cursor.Consume('}'))
                {
                    failure.message = "missing '}'";
                    failure.position = open;
                    return false;
                }
                std::string decoration = ToLower(Trim(inner));
                if(decoration.empty())
                    continue;
                if(decoration == "z")
                {
                    operand.zeroing = true;
                }
                else if(decoration == "sae")
                {
                    operand.sae = true;
                }
                else if(decoration == "eh")
                {
                    operand.evictionHint = true;
                }
                else if(decoration == "dcba") operand.swizzle = ZYDIS_SWIZZLE_MODE_DCBA;
                else if(decoration == "cdab") operand.swizzle = ZYDIS_SWIZZLE_MODE_CDAB;
                else if(decoration == "badc") operand.swizzle = ZYDIS_SWIZZLE_MODE_BADC;
                else if(decoration == "dacb") operand.swizzle = ZYDIS_SWIZZLE_MODE_DACB;
                else if(decoration == "aaaa") operand.swizzle = ZYDIS_SWIZZLE_MODE_AAAA;
                else if(decoration == "bbbb") operand.swizzle = ZYDIS_SWIZZLE_MODE_BBBB;
                else if(decoration == "cccc") operand.swizzle = ZYDIS_SWIZZLE_MODE_CCCC;
                else if(decoration == "dddd") operand.swizzle = ZYDIS_SWIZZLE_MODE_DDDD;
                else if(decoration == "float16") operand.conversion = ZYDIS_CONVERSION_MODE_FLOAT16;
                else if(decoration == "sint8") operand.conversion = ZYDIS_CONVERSION_MODE_SINT8;
                else if(decoration == "uint8") operand.conversion = ZYDIS_CONVERSION_MODE_UINT8;
                else if(decoration == "sint16") operand.conversion = ZYDIS_CONVERSION_MODE_SINT16;
                else if(decoration == "uint16") operand.conversion = ZYDIS_CONVERSION_MODE_UINT16;
                else if(decoration == "rn" || decoration == "rd" || decoration == "ru" || decoration == "rz")
                {
                    operand.rounding = decoration == "rn" ? ZYDIS_ROUNDING_MODE_RN :
                                        decoration == "rd" ? ZYDIS_ROUNDING_MODE_RD :
                                        decoration == "ru" ? ZYDIS_ROUNDING_MODE_RU :
                                        ZYDIS_ROUNDING_MODE_RZ;
                }
                else if(decoration == "rn-sae" || decoration == "rd-sae" ||
                        decoration == "ru-sae" || decoration == "rz-sae")
                {
                    operand.rounding = decoration == "rn-sae" ? ZYDIS_ROUNDING_MODE_RN :
                                        decoration == "rd-sae" ? ZYDIS_ROUNDING_MODE_RD :
                                        decoration == "ru-sae" ? ZYDIS_ROUNDING_MODE_RU :
                                        ZYDIS_ROUNDING_MODE_RZ;
                    operand.sae = true;
                }
                else if(decoration == "1to2") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_2; }
                else if(decoration == "1to4") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_4; }
                else if(decoration == "1to8") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_8; }
                else if(decoration == "1to16") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_16; }
                else if(decoration == "1to32") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_32; }
                else if(decoration == "1to64") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_1_TO_64; }
                else if(decoration == "2to4") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_2_TO_4; }
                else if(decoration == "2to8") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_2_TO_8; }
                else if(decoration == "2to16") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_2_TO_16; }
                else if(decoration == "4to8") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_4_TO_8; }
                else if(decoration == "4to16") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_4_TO_16; }
                else if(decoration == "8to16") { operand.broadcast = true; operand.broadcastMode = ZYDIS_BROADCAST_MODE_8_TO_16; }
                else
                {
                    ZydisRegister reg = FindRegister(decoration);
                    if(reg != ZYDIS_REGISTER_NONE)
                    {
                        operand.hasMask = true;
                        operand.mask = reg;
                    }
                    // Other decorations (eh, int8, uint8, ...) are hints the
                    // encoder derives from the operands; ignore them.
                }
            }
        }

        // -----------------------------------------------------------------
        // Operand parser
        // -----------------------------------------------------------------

        bool ParseOperand(const Options & options, const std::string & text, Operand & operand,
                          ParseFailure & failure)
        {
            Cursor cursor(text);
            cursor.SkipSpaces();
            if(cursor.AtEnd())
            {
                failure.message = "empty operand";
                failure.position = 0;
                return false;
            }
            operand = Operand();
            operand.text = text;

            if(cursor.ConsumeNoCase("short"))
                operand.hintShort = true;
            else if(cursor.ConsumeNoCase("near"))
                operand.hintNear = true;
            else if(cursor.ConsumeNoCase("far"))
                operand.hintFar = true;
            cursor.SkipSpaces();

            // Segment override before memory: fs:[0x30]
            ZydisRegister segment = ZYDIS_REGISTER_NONE;
            if(IsIdentStart(cursor.Peek()))
            {
                size_t save = cursor.Pos();
                std::string word = ToLower(cursor.ReadWord());
                if(IsSegmentName(word) && cursor.Consume(':'))
                    segment = FindRegister(word);
                else
                    cursor.SetPos(save);
            }

            // Size keyword.
            int size = 0;
            bool sizeExplicit = false;
            if(IsIdentStart(cursor.Peek()))
            {
                size_t save = cursor.Pos();
                std::string word = ToLower(cursor.ReadWord());
                int found = FindSize(word);
                if(found >= 0)
                {
                    size = found;
                    sizeExplicit = size > 0;
                    cursor.SkipSpaces();
                    size_t savePtr = cursor.Pos();
                    if(cursor.ConsumeNoCase("ptr"))
                        cursor.SkipSpaces();
                    else
                        cursor.SetPos(savePtr);
                }
                else
                    cursor.SetPos(save);
            }

            // Segment override after the size: "qword ptr fs:[0x30]".
            if(IsIdentStart(cursor.Peek()))
            {
                size_t save = cursor.Pos();
                std::string word = ToLower(cursor.ReadWord());
                if(IsSegmentName(word) && cursor.Consume(':'))
                    segment = FindRegister(word);
                else
                    cursor.SetPos(save);
            }

            // "offset symbol"
            if(cursor.ConsumeNoCase("offset"))
                cursor.SkipSpaces();

            // Memory.
            if(cursor.Peek() == '[')
            {
                cursor.SetPos(cursor.Pos() + 1);
                ExprParser expr(options, cursor, failure);
                Linear linear;
                ZydisRegister innerSegment = ZYDIS_REGISTER_NONE;
                if(!expr.ParseLinear(linear, innerSegment))
                    return false;
                cursor.SkipSpaces();
                if(!cursor.Consume(']'))
                {
                    failure.message = "missing ']'";
                    failure.position = cursor.Pos();
                    return false;
                }
                if(segment == ZYDIS_REGISTER_NONE)
                    segment = innerSegment;

                operand.type = OperandType::Memory;
                operand.mem.base = linear.hasBase ? linear.base : ZYDIS_REGISTER_NONE;
                operand.mem.index = linear.hasIndex ? linear.index : ZYDIS_REGISTER_NONE;
                operand.mem.scale = linear.hasIndex ? linear.scale : 1;
                operand.mem.displacement = linear.disp;
                operand.mem.hasDisplacement = linear.hasDisp;
                operand.mem.size = size;
                operand.mem.segment = segment;
                operand.sizeExplicit = sizeExplicit;
                if(!linear.hasRegister())
                    operand.mem.absolute = true;
                if(linear.hasBase && (linear.base == ZYDIS_REGISTER_RIP ||
                                      linear.base == ZYDIS_REGISTER_EIP))
                    operand.mem.ripRelative = true;
                if(!ParseDecorators(cursor, operand, failure))
                    return false;
                cursor.SkipSpaces();
                if(!cursor.AtEnd())
                {
                    failure.message = "unexpected text after the memory operand";
                    failure.position = cursor.Pos();
                    return false;
                }
                return true;
            }

            // Register (with optional st(n) form).
            if(IsIdentStart(cursor.Peek()))
            {
                size_t save = cursor.Pos();
                std::string word = cursor.ReadWord();
                std::string lower = ToLower(word);
                if(lower == "st" && cursor.Consume('('))
                {
                    size_t close = text.find(')', cursor.Pos());
                    if(close == std::string::npos)
                    {
                        failure.message = "missing ')' after st(";
                        failure.position = save;
                        return false;
                    }
                    std::string index = Trim(text.substr(cursor.Pos(), close - cursor.Pos()));
                    cursor.SetPos(close + 1);
                    word = "st" + index;
                }
                ZydisRegister reg = FindRegister(word);
                if(reg != ZYDIS_REGISTER_NONE)
                {
                    operand.type = OperandType::Register;
                    operand.reg = reg;
                    operand.sizeExplicit = sizeExplicit;
                    if(!ParseDecorators(cursor, operand, failure))
                        return false;
                    cursor.SkipSpaces();
                    if(!cursor.AtEnd())
                    {
                        failure.message = "unexpected text after the register";
                        failure.position = cursor.Pos();
                        return false;
                    }
                    return true;
                }
                cursor.SetPos(save);
            }

            // Immediate expression.
            ExprParser expr(options, cursor, failure);
            uint64_t value = 0;
            size_t exprStart = cursor.Pos();
            if(!expr.ParseImmediate(value))
            {
                // Let the debugger evaluate the whole remaining text, e.g.
                // kernel32:MessageBoxA or a complex expression.
                std::string rest = Trim(text.substr(exprStart));
                if(options.resolver && !rest.empty())
                {
                    uint64_t resolved = 0;
                    if(options.resolver(rest.c_str(), options.userData, &resolved))
                    {
                        operand.type = OperandType::Immediate;
                        operand.imm = resolved;
                        return true;
                    }
                }
                return false;
            }

            cursor.SkipSpaces();
            if(cursor.Consume(':'))
            {
                uint64_t offset = 0;
                if(!expr.ParseImmediate(offset))
                    return false;
                // The fields are 16/32 bits wide; values that do not fit
                // (ignoring sign extension) must be rejected instead of
                // being silently truncated here and matched against the
                // truncated value during encoder verification.
                auto fits = [](uint64_t v, unsigned bits) -> bool
                {
                    const uint64_t mask = (1ull << bits) - 1;
                    const uint64_t high = v & ~mask;
                    return high == 0 || high == ~mask;
                };
                if(!fits(value, 16) || !fits(offset, 32))
                {
                    failure.message = "far pointer segment/offset does not fit";
                    failure.position = cursor.Pos();
                    return false;
                }
                operand.type = OperandType::Pointer;
                operand.ptrSegment = (uint16_t)value;
                operand.ptrOffset = (uint32_t)offset;
                cursor.SkipSpaces();
                if(!cursor.AtEnd())
                {
                    failure.message = "unexpected text after the far pointer";
                    failure.position = cursor.Pos();
                    return false;
                }
                return true;
            }

            operand.type = OperandType::Immediate;
            operand.imm = value;
            if(!ParseDecorators(cursor, operand, failure))
                return false;
            cursor.SkipSpaces();
            if(!cursor.AtEnd())
            {
                failure.message = "unexpected text after the operand";
                failure.position = cursor.Pos();
                return false;
            }
            return true;
        }

        // -----------------------------------------------------------------
        // Instruction parser
        // -----------------------------------------------------------------

        bool SplitOperands(const std::string & text, std::vector<std::string> & parts)
        {
            parts.clear();
            int depth = 0;
            bool quoted = false;
            size_t start = 0;
            for(size_t i = 0; i < text.size(); i++)
            {
                char c = text[i];
                if(quoted)
                {
                    if(c == '\\')
                        i++; // skip the escaped character (handles '\\' too)
                    else if(c == '\'')
                        quoted = false;
                    continue;
                }
                if(c == '\'')
                {
                    quoted = true;
                    continue;
                }
                if(c == '[' || c == '(' || c == '{')
                    depth++;
                else if(c == ']' || c == ')' || c == '}')
                    depth--;
                if(c == ',' && depth == 0)
                {
                    parts.push_back(Trim(text.substr(start, i - start)));
                    start = i + 1;
                }
            }
            parts.push_back(Trim(text.substr(start)));
            return true;
        }

        bool ParseOperandList(const Options & options, const std::string & text,
                              Instruction & instruction, ParseFailure & failure)
        {
            std::vector<std::string> parts;
            SplitOperands(text, parts);
            for(size_t i = 0; i < parts.size(); i++)
            {
                if(parts[i].empty())
                {
                    failure.message = "empty operand";
                    failure.position = 0;
                    return false;
                }
                Operand operand;
                if(!ParseOperand(options, parts[i], operand, failure))
                {
                    failure.message = "operand " + std::to_string(i + 1) + ": " + failure.message;
                    return false;
                }
                instruction.operands.push_back(operand);
            }
            return true;
        }

        // APX instruction-level decorations: `{nf}` and `{dfv=cf, zf, ...}`.
        // They are printed before the operands.
        void ApplyInstructionDecorator(const std::string & inner, Instruction & instruction)
        {
            std::string decoration = ToLower(Trim(inner));
            if(decoration == "nf")
            {
                instruction.noFlags = true;
                return;
            }
            if(StartsWithNoCase(decoration, "dfv="))
            {
                std::string flags = decoration.substr(4);
                size_t start = 0;
                while(start <= flags.size())
                {
                    size_t comma = flags.find(',', start);
                    std::string flag = Trim(flags.substr(start,
                                                       comma == std::string::npos ? std::string::npos :
                                                       comma - start));
                    if(flag == "cf") instruction.defaultFlags |= ZYDIS_DFV_CF;
                    else if(flag == "zf") instruction.defaultFlags |= ZYDIS_DFV_ZF;
                    else if(flag == "sf") instruction.defaultFlags |= ZYDIS_DFV_SF;
                    else if(flag == "of") instruction.defaultFlags |= ZYDIS_DFV_OF;
                    if(comma == std::string::npos)
                        break;
                    start = comma + 1;
                }
            }
        }

        bool ConsumeInstructionDecorators(Cursor & cursor, Instruction & instruction,
                                          std::string & error)
        {
            while(true)
            {
                cursor.SkipSpaces();
                if(cursor.Peek() != '{')
                    return true;
                const size_t open = cursor.Pos();
                cursor.SetPos(open + 1);
                std::string inner;
                while(!cursor.AtEnd() && cursor.Peek() != '}')
                {
                    inner.push_back(cursor.Peek());
                    cursor.SetPos(cursor.Pos() + 1);
                }
                if(!cursor.Consume('}'))
                {
                    error = "missing '}'";
                    return false;
                }
                ApplyInstructionDecorator(inner, instruction);
            }
        }

        // "mov rax 23443", "imul rax rbx 5": retry with top-level spaces as
        // separators. Splits are tried left to right; the remainder is first
        // tried as a single operand (so "mov eax 1 + 2" keeps working) and
        // then recursively. The total search effort is capped: with a
        // pathological long input this runs on the GUI validation path and
        // must stay well below a frame's budget.
        bool ParseImplicitOperandsRec(const Options & options, const std::string & text,
                                      std::vector<Operand> & out, int maxOperands, int & attempts)
        {
            if(maxOperands < 2 || attempts > 512)
                return false;
            int depth = 0;
            bool quoted = false;
            for(size_t i = 1; i < text.size(); i++)
            {
                char c = text[i];
                if(quoted)
                {
                    if(c == '\\')
                        i++; // skip the escaped character
                    else if(c == '\'')
                        quoted = false;
                    continue;
                }
                if(c == '\'')
                {
                    quoted = true;
                    continue;
                }
                if(c == '[' || c == '(' || c == '{')
                    depth++;
                else if(c == ']' || c == ')' || c == '}')
                    depth--;
                if(depth != 0 || !std::isspace((unsigned char)c))
                    continue;
                std::string left = Trim(text.substr(0, i));
                std::string right = Trim(text.substr(i));
                if(left.empty() || right.empty())
                    continue;

                attempts++;
                Operand first;
                ParseFailure firstFailure;
                if(!ParseOperand(options, left, first, firstFailure))
                    continue;
                attempts++;
                Operand second;
                ParseFailure secondFailure;
                if(ParseOperand(options, right, second, secondFailure))
                {
                    out.clear();
                    out.push_back(first);
                    out.push_back(second);
                    return true;
                }
                std::vector<Operand> rest;
                if(ParseImplicitOperandsRec(options, right, rest, maxOperands - 1, attempts))
                {
                    out.clear();
                    out.push_back(first);
                    out.insert(out.end(), rest.begin(), rest.end());
                    return true;
                }
            }
            return false;
        }

        bool ParseImplicitOperands(const Options & options, const std::string & text,
                                   Instruction & instruction, ParseFailure & failure)
        {
            (void)failure;
            if(text.size() > 1024)
                return false;
            std::vector<Operand> operands;
            int attempts = 0;
            if(!ParseImplicitOperandsRec(options, text, operands, 5, attempts))
                return false;
            instruction.operands = operands;
            return true;
        }

        void ApplyDecorators(Instruction & instruction)
        {
            for(auto & operand : instruction.operands)
            {
                if(operand.hintShort)
                    instruction.forceShort = true;
                if(operand.hintNear)
                    instruction.forceNear = true;
                if(operand.hintFar)
                    instruction.forceFar = true;
                if(operand.evictionHint)
                    instruction.hasEvictionHint = true;
                if(operand.swizzle != ZYDIS_SWIZZLE_MODE_NONE)
                    instruction.swizzle = operand.swizzle;
                if(operand.conversion != ZYDIS_CONVERSION_MODE_NONE)
                    instruction.conversion = operand.conversion;
                if(operand.hasMask)
                {
                    instruction.anyMask = true;
                    if(operand.mask != ZYDIS_REGISTER_NONE)
                        instruction.mask = operand.mask;
                }
                if(operand.zeroing)
                {
                    instruction.zeroing = true;
                    instruction.anyMask = true;
                }
                if(operand.broadcast)
                    instruction.hasBroadcast = true;
                if(operand.sae)
                    instruction.hasSae = true;
                if(operand.rounding != ZYDIS_ROUNDING_MODE_NONE)
                    instruction.rounding = operand.rounding;
            }
        }
    }

    bool ParseInstruction(const Options & options, const std::string & text,
                          Instruction & instruction, std::string & error)
    {
        instruction = Instruction();

        // Strip comments outside quotes; tabs become spaces. Escaped
        // characters inside a char literal ('\'') must not end the quote.
        std::string normalized;
        normalized.reserve(text.size());
        bool quoted = false;
        for(size_t i = 0; i < text.size(); i++)
        {
            char c = text[i];
            if(quoted)
            {
                normalized.push_back(c);
                if(c == '\\' && i + 1 < text.size())
                    normalized.push_back(text[++i]);
                else if(c == '\'')
                    quoted = false;
                continue;
            }
            if(c == '\'')
            {
                quoted = true;
                normalized.push_back(c);
                continue;
            }
            if(c == ';' || (c == '/' && i + 1 < text.size() && text[i + 1] == '/'))
                break;
            if(c == '\t')
                c = ' ';
            normalized.push_back(c);
        }
        normalized = Trim(normalized);
        if(normalized.empty())
        {
            error = "empty instruction";
            return false;
        }

        Cursor cursor(normalized);
        cursor.SkipSpaces();

        // `{nf}`/`{dfv=...}` may precede the mnemonic (APX).
        if(!ConsumeInstructionDecorators(cursor, instruction, error))
            return false;
        cursor.SkipSpaces();

        // Prefixes.
        while(true)
        {
            size_t save = cursor.Pos();
            std::string word = ToLower(cursor.ReadWord());
            if(word.empty())
            {
                cursor.SetPos(save);
                break;
            }
            if(word == "data16" || word == "data32" || word == "addr16" || word == "addr32")
            {
                if(word == "data16") instruction.operandSizeHint = ZYDIS_OPERAND_SIZE_HINT_16;
                else if(word == "data32") instruction.operandSizeHint = ZYDIS_OPERAND_SIZE_HINT_32;
                else if(word == "addr16") instruction.addressSizeHint = ZYDIS_ADDRESS_SIZE_HINT_16;
                else instruction.addressSizeHint = ZYDIS_ADDRESS_SIZE_HINT_32;
                cursor.SkipSpaces();
                continue;
            }
            ZydisInstructionAttributes attr = 0;
            if(FindPrefix(word, attr))
            {
                instruction.prefixes |= attr;
                if(word == "rep" || word == "repe" || word == "repz")
                    instruction.sawRep = true;
                if(word == "repne" || word == "repnz")
                    instruction.sawRepne = true;
                cursor.SkipSpaces();
                continue;
            }
            cursor.SetPos(save);
            break;
        }

        // Mnemonic.
        std::string mnemonic = cursor.ReadWord();
        if(mnemonic.empty())
        {
            error = "expected an instruction mnemonic";
            return false;
        }
        std::string lowerMnemonic = ToLower(mnemonic);
        instruction.mnemonic = FindMnemonic(mnemonic);
        if(lowerMnemonic == "movabs")
        {
            instruction.mnemonic = ZYDIS_MNEMONIC_MOV;
            instruction.forceImm64 = true;
        }
        else if(lowerMnemonic == "retf" || lowerMnemonic == "retfq")
        {
            instruction.mnemonic = ZYDIS_MNEMONIC_RET;
            instruction.forceFar = true;
        }
        if(instruction.mnemonic == ZYDIS_MNEMONIC_INVALID)
        {
            std::string suggestion = SuggestMnemonic(mnemonic);
            error = "unknown mnemonic '" + mnemonic + "'";
            if(!suggestion.empty())
                error += " (did you mean '" + suggestion + "'?)";
            return false;
        }

        cursor.SkipSpaces();
        if(cursor.AtEnd())
            return true;

        // Instruction-level decorators (APX {nf}/{dfv=...}) precede operands.
        if(!ConsumeInstructionDecorators(cursor, instruction, error))
            return false;
        if(cursor.AtEnd())
            return true;

        std::string operandsText = Trim(normalized.substr(cursor.Pos()));
        // "ret far" / "retf" without an operand: the far keyword is the only
        // thing left and is not an operand.
        if(instruction.mnemonic == ZYDIS_MNEMONIC_RET &&
                (ToLower(operandsText) == "far" || ToLower(operandsText) == "near"))
        {
            if(ToLower(operandsText) == "far")
                instruction.forceFar = true;
            return true;
        }
        ParseFailure failure;
        std::vector<std::string> parts;
        SplitOperands(operandsText, parts);
        if(parts.size() == 1)
        {
            Instruction copy = instruction;
            if(ParseImplicitOperands(options, operandsText, copy, failure))
            {
                instruction = copy;
                ApplyDecorators(instruction);
                return true;
            }
        }

        if(!ParseOperandList(options, operandsText, instruction, failure))
        {
            error = failure.message;
            return false;
        }
        ApplyDecorators(instruction);
        return true;
    }
}
