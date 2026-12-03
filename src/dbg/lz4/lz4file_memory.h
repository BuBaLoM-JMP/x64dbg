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
// helpers on top of the block API that lz4.dll also exports, so the database can
// be read straight into memory and written from memory:
//
//   [uint32 magic = 0x184C2102]
//   repeat: [uint32 blockSize][blockSize bytes of LZ4 block data]
//   (a zero blockSize terminates the stream; the writer omits it)
//
// A block covers at most 8 MiB of input and, unlike a real LZ4 stream, blocks do
// not reference each other. That is what makes a large database cheap here:
// blocks are decompressed and compressed on all available cores, and compression
// streams through a fixed-size window instead of holding the whole payload.
//
// If a block does not compress, its original content is stored instead and the
// high bit of blockSize is set, exactly like the reference LZ4file
// implementation. The produced data is byte-compatible with what
// LZ4_decompress_file(W) expects, and the reader also accepts any file produced
// by LZ4_compress_file(W).

#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "lz4.h"
#include "lz4hc.h"

namespace Lz4FileMemory
{
    constexpr uint32_t LegacyMagicNumber = 0x184C2102;
    constexpr size_t BlockSize = 8u * 1024u * 1024u;
    constexpr uint32_t RawBlockFlag = 0x80000000u;
    constexpr size_t MaxThreads = 24;
    // How many blocks are compressed at once. Bounds the extra memory to
    // MaxInFlight * (block + compressed block) instead of the whole database.
    constexpr size_t MaxInFlight = 12;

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

    inline unsigned threadsFor(size_t bytes, size_t minBytesPerThread)
    {
        auto hardware = std::thread::hardware_concurrency();
        if(hardware == 0)
            hardware = 1;
        const size_t byWork = std::max<size_t>(1, bytes / std::max<size_t>(1, minBytesPerThread));
        return unsigned(std::min<size_t>({ size_t(hardware), MaxThreads, byWork }));
    }

    // Runs fn(index) for [0, count) on up to `threads` threads.
    template<class TFn>
    inline void parallelFor(size_t count, unsigned threads, TFn fn)
    {
        if(count == 0)
            return;
        if(threads <= 1 || count == 1)
        {
            for(size_t i = 0; i < count; i++)
                fn(i);
            return;
        }

        std::atomic<size_t> next(0);
        const auto worker = [&]()
        {
            for(;;)
            {
                const size_t index = next.fetch_add(1, std::memory_order_relaxed);
                if(index >= count)
                    return;
                fn(index);
            }
        };

        std::vector<std::thread> pool;
        pool.reserve(threads);
        for(unsigned i = 0; i < threads; i++)
            pool.emplace_back(worker);
        for(auto & thread : pool)
            thread.join();
    }

    struct Block
    {
        size_t offset;  // source offset of the payload inside the file buffer
        size_t payload; // number of stored bytes
        bool raw;       // stored uncompressed
    };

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
        const auto size = size_t(fileSize.QuadPart);

        std::vector<char> file(size);
        const bool readOk = readAll(hFile, file.data(), file.size());
        CloseHandle(hFile);
        if(!readOk)
            return LZ4_FAILED_OPEN_INPUT;

        uint32_t magic = 0;
        if(size < sizeof(magic))
        {
            data = std::move(file);
            return LZ4_INVALID_ARCHIVE;
        }
        memcpy(&magic, file.data(), sizeof(magic));
        if(magic != LegacyMagicNumber)
        {
            data = std::move(file);
            return LZ4_INVALID_ARCHIVE;
        }

        // Collect the block descriptors first: it makes the parallel decompression
        // independent of the file layout and validates the frame before writing
        // anything into the output buffer.
        std::vector<Block> blocks;
        size_t pos = sizeof(magic);
        while(pos + sizeof(uint32_t) <= file.size())
        {
            uint32_t blockSize = 0;
            memcpy(&blockSize, file.data() + pos, sizeof(blockSize));
            pos += sizeof(blockSize);
            if(blockSize == 0)
                break; // explicit end marker (not written by LZ4_compress_fileW)

            Block block = {};
            block.raw = (blockSize & RawBlockFlag) != 0;
            block.payload = size_t(blockSize & ~RawBlockFlag);
            if(block.payload == 0 || pos + block.payload > file.size())
                return LZ4_CORRUPTED_ARCHIVE;
            block.offset = pos;
            pos += block.payload;
            blocks.push_back(block);
        }
        if(blocks.empty())
            return LZ4_CORRUPTED_ARCHIVE;

        const bool anyRaw = std::any_of(blocks.begin(), blocks.end(), [](const Block & block) { return block.raw; });
        const bool allButLastFull = !anyRaw && std::all_of(blocks.begin(), blocks.end() - 1, [](const Block & block)
        {
            return block.payload != 0; // payload is compressed data, not the output size
        });
        (void)allButLastFull;

        if(anyRaw)
        {
            // Raw blocks make the output size dependent on the payload sizes; the
            // generic sequential path below is exact and this never happens for
            // real databases (JSON compresses well).
            const size_t threads = threadsFor(size, 4u << 20);
            std::vector<std::vector<char>> decoded(blocks.size());
            std::vector<size_t> decodedSize(blocks.size(), 0);
            parallelFor(blocks.size(), unsigned(threads), [&](size_t index)
            {
                const auto & block = blocks[index];
                if(block.raw)
                {
                    decoded[index].assign(file.begin() + block.offset, file.begin() + block.offset + block.payload);
                    decodedSize[index] = block.payload;
                    return;
                }
                decoded[index].resize(BlockSize);
                const int produced = LZ4_decompress_safe(file.data() + block.offset, decoded[index].data(),
                                                         int(block.payload), int(BlockSize));
                if(produced <= 0)
                    return;
                decodedSize[index] = size_t(produced);
            });
            data.clear();
            for(size_t i = 0; i < blocks.size(); i++)
            {
                if(decodedSize[i] == 0)
                {
                    data.clear();
                    return LZ4_CORRUPTED_ARCHIVE;
                }
                data.insert(data.end(), decoded[i].begin(), decoded[i].begin() + decodedSize[i]);
            }
            return LZ4_SUCCESS;
        }

        // All blocks are compressed. Every block except the last expands to exactly
        // BlockSize (LZ4_compress_file writes full input blocks), so the output
        // layout is known after decoding just the last block.
        const size_t lastIndex = blocks.size() - 1;
        std::vector<char> lastBlock(BlockSize);
        const int lastProduced = LZ4_decompress_safe(file.data() + blocks[lastIndex].offset, lastBlock.data(),
                                                     int(blocks[lastIndex].payload), int(BlockSize));
        if(lastProduced <= 0)
            return LZ4_CORRUPTED_ARCHIVE;

        data.resize(lastIndex * BlockSize + size_t(lastProduced));
        const unsigned threads = unsigned(threadsFor(size, 2u << 20));
        const bool parallelOk = [&]()
        {
            std::atomic<bool> ok(true);
            parallelFor(lastIndex, threads, [&](size_t index)
            {
                const auto & block = blocks[index];
                const int produced = LZ4_decompress_safe(file.data() + block.offset, data.data() + index * BlockSize,
                                                         int(block.payload), int(BlockSize));
                if(produced != int(BlockSize))
                    ok.store(false, std::memory_order_relaxed);
            });
            return ok.load();
        }();
        if(!parallelOk)
        {
            data.clear();
            return LZ4_CORRUPTED_ARCHIVE;
        }
        memcpy(data.data() + lastIndex * BlockSize, lastBlock.data(), size_t(lastProduced));
        return LZ4_SUCCESS;
    }

    /**
    \brief Compresses a file in place with the same legacy frame LZ4_compress_fileW produces.

    The file is read block by block, the blocks are compressed in parallel and the
    result is written in order to a temporary file that then replaces the original.
    Peak extra memory is bounded by MaxInFlight blocks rather than by the size of
    the database.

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
        const auto totalSize = size_t(fileSize.QuadPart);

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

        const unsigned threads = unsigned(threadsFor(totalSize, 2u << 20));
        const size_t inFlight = std::min<size_t>({ size_t(threads), MaxInFlight,
                                                   (totalSize + BlockSize - 1) / BlockSize });
        struct Slot
        {
            std::vector<char> source;
            std::vector<char> packed;
        };
        std::vector<Slot> slots(inFlight > 0 ? inFlight : 1);
        for(auto & slot : slots)
            slot.packed.resize(size_t(LZ4_compressBound(int(BlockSize))));

        while(success)
        {
            // Fill the window with the next blocks.
            size_t filled = 0;
            while(filled < slots.size())
            {
                DWORD read = 0;
                slots[filled].source.resize(BlockSize);
                if(!::ReadFile(hIn, slots[filled].source.data(), DWORD(BlockSize), &read, nullptr))
                {
                    success = false;
                    break;
                }
                if(read == 0)
                {
                    slots[filled].source.clear();
                    break;
                }
                slots[filled].source.resize(read);
                filled++;
            }
            if(!success || filled == 0)
                break;

            // Compress the window in parallel (0 == incompressible for this block).
            parallelFor(filled, threads, [&](size_t index)
            {
                auto & slot = slots[index];
                const int chunk = int(slot.source.size());
                const int packed = (highCompression
                                    ? LZ4_compressHC(slot.source.data(), slot.packed.data(), chunk)
                                    : LZ4_compress(slot.source.data(), slot.packed.data(), chunk));
                if(packed <= 0)
                    slot.packed.clear();
                else
                    slot.packed.resize(size_t(packed));
            });

            // ... and write the results in order.
            for(size_t index = 0; index < filled && success; index++)
            {
                auto & slot = slots[index];
                if(slot.packed.empty())
                {
                    const uint32_t rawSize = uint32_t(slot.source.size()) | RawBlockFlag;
                    success = writeAll(hOut, &rawSize, sizeof(rawSize))
                              && writeAll(hOut, slot.source.data(), slot.source.size());
                }
                else
                {
                    const uint32_t packedSize = uint32_t(slot.packed.size());
                    success = writeAll(hOut, &packedSize, sizeof(packedSize))
                              && writeAll(hOut, slot.packed.data(), slot.packed.size());
                }
                // Keep the capacity so the next window does not reallocate, but do
                // not keep the (large) data alive.
                slot.source.clear();
                slot.packed.resize(size_t(LZ4_compressBound(int(BlockSize))));
            }

            if(filled < slots.size())
                break; // last (short) window
            if(totalSize == 0)
                break;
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
