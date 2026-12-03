#pragma once

// In-memory access to the LZ4-compressed x64dbg database file (*.dd64).
//
// The lz4.dll shipped with x64dbg only exposes file-to-file helpers
// (LZ4_compress_file(W)/LZ4_decompress_file(W)). Those force the database layer
// to decompress the .dd64 into the same path, map it, parse it and then
// recompress the file in place - two full rewrites of a file that can be
// hundreds of megabytes for large targets.
//
// This header reimplements the (very small) legacy LZ4 frame used by those
// helpers on top of the streaming API that lz4.dll also exports, so the
// database can be read straight into memory and written from memory:
//
//   [uint32 magic = 0x184C2102]
//   repeat: [uint32 blockSize][blockSize bytes of LZ4 block data]
//   (a zero blockSize terminates the stream; the writer omits it)
//
// A block covers at most 8 MiB of input. If a block does not compress, its
// original content is stored instead and the high bit of blockSize is set,
// exactly like the reference LZ4file implementation. The produced data is
// byte-compatible with what LZ4_decompress_file(W) expects, and the reader
// also accepts files produced by LZ4_compress_file(W).

#include <Windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "lz4.h"
#include "lz4hc.h"

namespace Lz4FileMemory
{
    constexpr uint32_t LegacyMagicNumber = 0x184C2102;
    constexpr size_t BlockSize = 8u * 1024u * 1024u;
    constexpr uint32_t RawBlockFlag = 0x80000000u;

    inline bool readAll(HANDLE hFile, void* buffer, size_t size)
    {
        auto* target = static_cast<char*>(buffer);
        while(size)
        {
            DWORD chunk = DWORD(std::min<size_t>(size, 1u << 20));
            DWORD read = 0;
            if(!::ReadFile(hFile, target, chunk, &read, nullptr) || read != chunk)
                return false;
            target += chunk;
            size -= chunk;
        }
        return true;
    }

    inline bool writeAll(HANDLE hFile, const void* buffer, size_t size)
    {
        auto* source = static_cast<const char*>(buffer);
        while(size)
        {
            DWORD chunk = DWORD(std::min<size_t>(size, 1u << 20));
            DWORD written = 0;
            if(!::WriteFile(hFile, source, chunk, &written, nullptr) || written != chunk)
                return false;
            source += chunk;
            size -= chunk;
        }
        return true;
    }

    /**
    \brief Reads a database file into memory, decompressing it when it is an LZ4 legacy stream.

    \param pathW Path of the file to read.
    \param data Receives the (decompressed) file content.
    \return LZ4_SUCCESS when a compressed stream was decompressed, LZ4_INVALID_ARCHIVE when the
    file was already plain data, and any other value on failure.
    */
    inline LZ4_STATUS ReadIntoMemory(const wchar_t* pathW, std::vector<char> & data)
    {
        data.clear();
        auto hFile = CreateFileW(pathW, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if(hFile == INVALID_HANDLE_VALUE)
            return LZ4_FAILED_OPEN_INPUT;

        LARGE_INTEGER fileSize = {};
        if(!GetFileSizeEx(hFile, &fileSize) || fileSize.QuadPart <= 0)
        {
            CloseHandle(hFile);
            return LZ4_FAILED_OPEN_INPUT;
        }
        const auto size = uint64_t(fileSize.QuadPart);

        // Read the first bytes to detect the legacy magic number.
        uint32_t magic = 0;
        const bool hasMagic = size >= sizeof(magic) && readAll(hFile, &magic, sizeof(magic)) && magic == LegacyMagicNumber;
        if(!hasMagic)
        {
            LARGE_INTEGER start = {};
            if(!SetFilePointerEx(hFile, start, nullptr, FILE_BEGIN))
            {
                CloseHandle(hFile);
                return LZ4_FAILED_OPEN_INPUT;
            }
            data.resize(size_t(size));
            if(!readAll(hFile, data.data(), data.size()))
            {
                data.clear();
                CloseHandle(hFile);
                return LZ4_FAILED_OPEN_INPUT;
            }
            CloseHandle(hFile);
            return LZ4_INVALID_ARCHIVE;
        }

        // Compressed: walk the blocks. Every block expands to at most BlockSize bytes.
        // JSON compresses roughly 8:1, so start with a 4x guess and grow on demand.
        data.reserve(size_t(size) * 4);
        std::vector<char> compressed;

        uint32_t blockSize = 0;
        while(readAll(hFile, &blockSize, sizeof(blockSize)))
        {
            if(blockSize == 0)
                break; // explicit end marker (not written by LZ4_compress_fileW)

            const bool raw = (blockSize & RawBlockFlag) != 0;
            const auto payload = size_t(blockSize & ~RawBlockFlag);
            if(payload == 0 || payload > size)
            {
                data.clear();
                CloseHandle(hFile);
                return LZ4_CORRUPTED_ARCHIVE;
            }

            compressed.resize(payload);
            if(!readAll(hFile, compressed.data(), payload))
            {
                data.clear();
                CloseHandle(hFile);
                return LZ4_CORRUPTED_ARCHIVE;
            }

            const auto produced = data.size();
            if(raw)
            {
                data.insert(data.end(), compressed.begin(), compressed.end());
                continue;
            }

            data.resize(produced + BlockSize);
            const int decompressed = LZ4_decompress_safe(compressed.data(), data.data() + produced,
                                                         int(payload), int(BlockSize));
            if(decompressed <= 0)
            {
                data.clear();
                CloseHandle(hFile);
                return LZ4_CORRUPTED_ARCHIVE;
            }
            data.resize(produced + size_t(decompressed));
        }

        CloseHandle(hFile);
        if(data.empty())
            return LZ4_CORRUPTED_ARCHIVE;
        return LZ4_SUCCESS;
    }

    /**
    \brief Compresses a file in place with the same legacy frame LZ4_compress_fileW produces.

    The file is read block by block and the result is written to a temporary file next
    to it, which then replaces the original: the database JSON tree is still alive at
    this point, so streaming keeps the extra memory at one 8 MiB block instead of a
    second copy of the whole database.

    \param pathW Path of the file to compress.
    \param highCompression Use the HC compressor (smaller files, slower).
    \return true on success.
    */
    inline bool CompressFileW(const wchar_t* pathW, bool highCompression = false)
    {
        auto hIn = CreateFileW(pathW, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if(hIn == INVALID_HANDLE_VALUE)
            return false;
        LARGE_INTEGER fileSize = {};
        if(!GetFileSizeEx(hIn, &fileSize) || fileSize.QuadPart <= 0)
        {
            CloseHandle(hIn);
            return false;
        }

        std::wstring tempPathW(pathW);
        tempPathW += L".compress";
        auto hOut = CreateFileW(tempPathW.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if(hOut == INVALID_HANDLE_VALUE)
        {
            CloseHandle(hIn);
            return false;
        }

        const uint32_t magic = LegacyMagicNumber;
        bool success = writeAll(hOut, &magic, sizeof(magic));

        const size_t blockBound = size_t(LZ4_compressBound(int(BlockSize)));
        std::vector<char> block(blockBound);
        std::vector<char> source(BlockSize);
        while(success)
        {
            DWORD read = 0;
            if(!::ReadFile(hIn, source.data(), DWORD(BlockSize), &read, nullptr) || read == 0)
                break;
            const auto chunk = int(read);
            const int compressed = highCompression
                                   ? LZ4_compressHC(source.data(), block.data(), chunk)
                                   : LZ4_compress(source.data(), block.data(), chunk);
            if(compressed <= 0)
            {
                // Store the block as-is, flagged so the reader knows it is not compressed.
                const uint32_t rawSize = uint32_t(chunk) | RawBlockFlag;
                success = writeAll(hOut, &rawSize, sizeof(rawSize)) && writeAll(hOut, source.data(), size_t(chunk));
                continue;
            }
            const uint32_t compressedSize = uint32_t(compressed);
            success = writeAll(hOut, &compressedSize, sizeof(compressedSize)) && writeAll(hOut, block.data(), size_t(compressed));
        }

        CloseHandle(hIn);
        CloseHandle(hOut);
        if(!success)
        {
            DeleteFileW(tempPathW.c_str());
            return false;
        }

        if(!MoveFileExW(tempPathW.c_str(), pathW, MOVEFILE_REPLACE_EXISTING))
        {
            DeleteFileW(tempPathW.c_str());
            return false;
        }
        return true;
    }
}
