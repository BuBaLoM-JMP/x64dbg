#include "PEStructure.h"

#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>

namespace pe
{
namespace
{
//Sizes from winnt.h
constexpr u32 kDosHeaderSize = 64;         //IMAGE_DOS_HEADER
constexpr u32 kNtSignatureSize = 4;        //"PE\0\0"
constexpr u32 kFileHeaderSize = 20;        //IMAGE_FILE_HEADER
constexpr u32 kOptionalHeader32Size = 224; //IMAGE_OPTIONAL_HEADER32
constexpr u32 kOptionalHeader64Size = 240; //IMAGE_OPTIONAL_HEADER64
constexpr u32 kDataDirectorySize = 8;      //IMAGE_DATA_DIRECTORY
constexpr u32 kSectionHeaderSize = 40;     //IMAGE_SECTION_HEADER
//Defensive limits so that corrupted headers cannot make us read megabytes.
constexpr u32 kMaxSections = 96;
constexpr u32 kMaxDirectories = 32;

std::string fmt(const char* format, ...)
{
    char buffer[512] = "";
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    return std::string(buffer);
}

struct Memory
{
    Address base;
    const Reader & reader;

    bool at(u32 offset, void* dest, u32 size) const
    {
        if(!reader || size == 0)
            return false;
        return reader(base + offset, dest, size);
    }

    bool number(u32 offset, u32 size, u64 & value) const
    {
        if(size != 1 && size != 2 && size != 4 && size != 8)
            return false;
        u8 raw[8] = {};
        if(!at(offset, raw, size))
            return false;
        value = 0;
        for(u32 i = 0; i < size; i++)
            value |= static_cast<u64>(raw[i]) << (i * 8);
        return true;
    }

    bool bytes(u32 offset, u32 size, std::vector<u8> & result) const
    {
        if(size == 0)
            return false;
        result.assign(size, 0);
        return at(offset, result.data(), size);
    }
};

std::string hex(u64 value, u32 size)
{
    return fmt("0x%0*llX", static_cast<int>(size * 2), static_cast<unsigned long long>(value));
}

std::string hexBytes(const std::vector<u8> & bytes, std::size_t limit = 32)
{
    std::string text;
    const std::size_t count = bytes.size() < limit ? bytes.size() : limit;
    for(std::size_t i = 0; i < count; i++)
    {
        if(i)
            text += ' ';
        text += fmt("%02X", bytes[i]);
    }
    if(bytes.size() > limit)
        text += " ...";
    return text;
}

std::string quoted(const std::vector<u8> & bytes)
{
    std::string text = "\"";
    for(std::size_t i = 0; i < bytes.size(); i++)
    {
        unsigned char c = bytes[i];
        if(c >= 0x20 && c < 0x7F)
            text += static_cast<char>(c);
        else if(c == 0)
            text += "\\0";
        else
            text += fmt("\\x%02X", c);
    }
    text += '"';
    return text;
}

std::string valueAndDecimal(u64 value, u32 size)
{
    return hex(value, size) + fmt(" (%llu)", static_cast<unsigned long long>(value));
}

Field makeField(const std::string & name, const std::string & type, u32 offset, u32 size,
                u64 value, const std::string & valueText, const std::string & comment)
{
    Field field;
    field.name = name;
    field.type = type;
    field.offset = offset;
    field.size = size;
    field.value = value;
    field.valueText = valueText;
    field.comment = comment;
    return field;
}

//Adds a numeric field read from memory. Returns false (and adds "<unreadable>") on failure.
bool addNumber(Node & node, const Memory & memory, const char* name, const char* type,
               u32 offset, u32 size, const std::string & comment)
{
    u64 value = 0;
    if(!memory.number(offset, size, value))
    {
        node.fields.push_back(makeField(name, type, offset, size, 0, "<unreadable>", comment));
        return false;
    }
    node.fields.push_back(makeField(name, type, offset, size, value, valueAndDecimal(value, size), comment));
    return true;
}

//Adds a fixed size byte array field (reserved fields, signatures, section names...).
bool addBytes(Node & node, const Memory & memory, const char* name, const char* type,
              u32 offset, u32 size, const std::string & comment)
{
    std::vector<u8> bytes;
    if(!memory.bytes(offset, size, bytes))
    {
        node.fields.push_back(makeField(name, type, offset, size, 0, "<unreadable>", comment));
        return false;
    }
    node.fields.push_back(makeField(name, type, offset, size, 0, hexBytes(bytes), comment));
    return true;
}

template<typename T>
bool readNumber(const Memory & memory, u32 offset, u32 size, T & value)
{
    u64 raw = 0;
    if(!memory.number(offset, size, raw))
        return false;
    value = static_cast<T>(raw);
    return true;
}

//----------------------------------------------------------------------------
// Enum decoding
//----------------------------------------------------------------------------
std::string machineNameImpl(u16 machine)
{
    switch(machine)
    {
    case 0x0000: return "IMAGE_FILE_MACHINE_UNKNOWN";
    case 0x0001: return "IMAGE_FILE_MACHINE_TARGET_HOST";
    case 0x014C: return "IMAGE_FILE_MACHINE_I386 (x86)";
    case 0x0162: return "IMAGE_FILE_MACHINE_R3000";
    case 0x0166: return "IMAGE_FILE_MACHINE_R4000";
    case 0x0168: return "IMAGE_FILE_MACHINE_R10000";
    case 0x0169: return "IMAGE_FILE_MACHINE_WCEMIPSV2";
    case 0x0184: return "IMAGE_FILE_MACHINE_ALPHA";
    case 0x01A2: return "IMAGE_FILE_MACHINE_SH3";
    case 0x01A3: return "IMAGE_FILE_MACHINE_SH3DSP";
    case 0x01A4: return "IMAGE_FILE_MACHINE_SH3E";
    case 0x01A6: return "IMAGE_FILE_MACHINE_SH4";
    case 0x01A8: return "IMAGE_FILE_MACHINE_SH5";
    case 0x01C0: return "IMAGE_FILE_MACHINE_ARM";
    case 0x01C2: return "IMAGE_FILE_MACHINE_THUMB";
    case 0x01C4: return "IMAGE_FILE_MACHINE_ARMNT";
    case 0x01D3: return "IMAGE_FILE_MACHINE_AM33";
    case 0x01F0: return "IMAGE_FILE_MACHINE_POWERPC";
    case 0x01F1: return "IMAGE_FILE_MACHINE_POWERPCFP";
    case 0x0200: return "IMAGE_FILE_MACHINE_IA64";
    case 0x0266: return "IMAGE_FILE_MACHINE_MIPS16";
    case 0x0284: return "IMAGE_FILE_MACHINE_ALPHA64";
    case 0x0366: return "IMAGE_FILE_MACHINE_MIPSFPU";
    case 0x0466: return "IMAGE_FILE_MACHINE_MIPSFPU16";
    case 0x0520: return "IMAGE_FILE_MACHINE_TRICORE";
    case 0x0CEF: return "IMAGE_FILE_MACHINE_CEF";
    case 0x0EBC: return "IMAGE_FILE_MACHINE_EBC";
    case 0x8664: return "IMAGE_FILE_MACHINE_AMD64 (x64)";
    case 0x9041: return "IMAGE_FILE_MACHINE_M32R";
    case 0xAA64: return "IMAGE_FILE_MACHINE_ARM64";
    case 0xC0EE: return "IMAGE_FILE_MACHINE_CEE";
    default: return "unknown machine";
    }
}

struct FlagName
{
    u64 mask;
    const char* name;
};

std::string decodeFlags(u64 value, const FlagName* flags, std::size_t count)
{
    std::string text;
    u64 remaining = value;
    for(std::size_t i = 0; i < count; i++)
    {
        if((value & flags[i].mask) == flags[i].mask)
        {
            if(!text.empty())
                text += " | ";
            text += flags[i].name;
            remaining &= ~flags[i].mask;
        }
    }
    if(remaining)
    {
        if(!text.empty())
            text += " | ";
        text += fmt("0x%llX", static_cast<unsigned long long>(remaining));
    }
    return text;
}

//----------------------------------------------------------------------------
// Structure parsing
//----------------------------------------------------------------------------
Node parseDosHeader(const Memory & memory, std::vector<u8> & dosHeader, u16 & magic, u32 & lfanew)
{
    Node node;
    node.name = "IMAGE_DOS_HEADER";
    node.offset = 0;
    node.size = kDosHeaderSize;
    node.comment = "DOS .EXE header, 64 bytes. Starts with 'MZ' (0x5A4D). "
                   "The only field the PE loader really needs is e_lfanew.";

    memory.bytes(0, kDosHeaderSize, dosHeader);
    magic = static_cast<u16>(dosHeader[0] | (dosHeader[1] << 8));
    lfanew = static_cast<u32>(dosHeader[0x3C]) | (static_cast<u32>(dosHeader[0x3D]) << 8) |
             (static_cast<u32>(dosHeader[0x3E]) << 16) | (static_cast<u32>(dosHeader[0x3F]) << 24);

    const std::string magicComment = magic == 0x5A4D
                                     ? "IMAGE_DOS_SIGNATURE 'MZ' (0x5A4D) - this is a DOS/PE image"
                                     : "not 'MZ' (0x5A4D) - this does not look like a PE image";

    addNumber(node, memory, "e_magic", "WORD", 0x00, 2, magicComment);
    addNumber(node, memory, "e_cblp", "WORD", 0x02, 2, "Bytes on last page of file (DOS only, ignored by PE)");
    addNumber(node, memory, "e_cp", "WORD", 0x04, 2, "Pages in file (DOS only)");
    addNumber(node, memory, "e_crlc", "WORD", 0x06, 2, "Relocations (DOS only)");
    addNumber(node, memory, "e_cparhdr", "WORD", 0x08, 2, "Size of header in paragraphs (DOS only)");
    addNumber(node, memory, "e_minalloc", "WORD", 0x0A, 2, "Minimum extra paragraphs needed (DOS only)");
    addNumber(node, memory, "e_maxalloc", "WORD", 0x0C, 2, "Maximum extra paragraphs needed (DOS only)");
    addNumber(node, memory, "e_ss", "WORD", 0x0E, 2, "Initial (relative) SS value (DOS only)");
    addNumber(node, memory, "e_sp", "WORD", 0x10, 2, "Initial SP value (DOS only)");
    addNumber(node, memory, "e_csum", "WORD", 0x12, 2, "Checksum (DOS only)");
    addNumber(node, memory, "e_ip", "WORD", 0x14, 2, "Initial IP value (DOS only)");
    addNumber(node, memory, "e_cs", "WORD", 0x16, 2, "Initial (relative) CS value (DOS only)");
    addNumber(node, memory, "e_lfarlc", "WORD", 0x18, 2, "File address of relocation table (DOS only)");
    addNumber(node, memory, "e_ovno", "WORD", 0x1A, 2, "Overlay number (DOS only)");
    addBytes(node, memory, "e_res[4]", "WORD[4]", 0x1C, 8, "Reserved words");
    addNumber(node, memory, "e_oemid", "WORD", 0x24, 2, "OEM identifier (for e_oeminfo)");
    addNumber(node, memory, "e_oeminfo", "WORD", 0x26, 2, "OEM information");
    addBytes(node, memory, "e_res2[10]", "WORD[10]", 0x28, 20, "Reserved words");
    node.fields.push_back(makeField("e_lfanew", "LONG (DWORD)", 0x3C, 4, lfanew, valueAndDecimal(lfanew, 4),
                                    "File offset of the NT headers ('PE\\0\\0'). "
                                    "IMAGE_NT_HEADERS starts at image base + e_lfanew."));
    return node;
}

Node parseNtSignatureAndFileHeader(const Memory & memory, u32 ntOffset, u32 & signature,
                                   u16 & machine, u16 & numberOfSections, u32 & timeDateStamp,
                                   u32 & pointerToSymbolTable, u32 & numberOfSymbols,
                                   u16 & sizeOfOptionalHeader, u16 & characteristics)
{
    Node node;
    node.name = "IMAGE_NT_HEADERS";
    node.offset = ntOffset;
    node.size = kNtSignatureSize + kFileHeaderSize;
    node.comment = "'PE\\0\\0' signature followed by IMAGE_FILE_HEADER";

    readNumber(memory, ntOffset, 4, signature);
    addNumber(node, memory, "Signature", "DWORD", ntOffset, 4,
              signature == 0x00004550 ? "IMAGE_NT_SIGNATURE \"PE\\0\\0\" (0x00004550)"
              : "unexpected value - the PE signature must be 0x00004550");

    readNumber(memory, ntOffset + 4, 2, machine);
    readNumber(memory, ntOffset + 6, 2, numberOfSections);
    readNumber(memory, ntOffset + 8, 4, timeDateStamp);
    readNumber(memory, ntOffset + 12, 4, pointerToSymbolTable);
    readNumber(memory, ntOffset + 16, 4, numberOfSymbols);
    readNumber(memory, ntOffset + 20, 2, sizeOfOptionalHeader);
    readNumber(memory, ntOffset + 22, 2, characteristics);

    //The file header is shown as its own child node so the tree mirrors the real layout.
    Node fileHeader;
    fileHeader.name = "IMAGE_FILE_HEADER";
    fileHeader.offset = ntOffset + 4;
    fileHeader.size = kFileHeaderSize;
    fileHeader.comment = "COFF file header, 20 bytes: machine type, section count, timestamp, "
                         "optional header size and file flags.";
    addNumber(fileHeader, memory, "Machine", "WORD", ntOffset + 4, 2,
              fmt("%s (0x%04X) - CPU the image was built for", machineName(machine).c_str(), machine));
    addNumber(fileHeader, memory, "NumberOfSections", "WORD", ntOffset + 6, 2,
              fmt("%u section header(s) follow the optional header", numberOfSections));
    const std::string timestamp = timestampText(timeDateStamp);
    addNumber(fileHeader, memory, "TimeDateStamp", "DWORD", ntOffset + 8, 4,
              timestamp.empty() ? "linker timestamp (0xFFFFFFFF = reproducible build)"
              : fmt("linker timestamp (UTC): %s%s", timestamp.c_str(),
                    timeDateStamp == 0xFFFFFFFF ? ", reproducible build" : ""));
    addNumber(fileHeader, memory, "PointerToSymbolTable", "DWORD", ntOffset + 12, 4,
              "COFF symbol table offset (0 = symbols stripped)");
    addNumber(fileHeader, memory, "NumberOfSymbols", "DWORD", ntOffset + 16, 4, "COFF symbol count");
    addNumber(fileHeader, memory, "SizeOfOptionalHeader", "WORD", ntOffset + 20, 2,
              fmt("size of IMAGE_OPTIONAL_HEADER%s; the section table starts right after it",
                  sizeOfOptionalHeader == kOptionalHeader32Size ? "32 (0xE0 = 224 bytes)"
                  : sizeOfOptionalHeader == kOptionalHeader64Size ? "64 (0xF0 = 240 bytes)"
                  : ""));
    addNumber(fileHeader, memory, "Characteristics", "WORD", ntOffset + 22, 2,
              "IMAGE_FILE_* flags: " + fileCharacteristicsText(characteristics));
    node.children.push_back(std::move(fileHeader));
    return node;
}

//Parses IMAGE_OPTIONAL_HEADER32/64. `optionalOffset` is absolute (base relative).
Node parseOptionalHeader(const Memory & memory, u32 optionalOffset, bool pe64, u32 sizeOfOptionalHeader,
                         Image & image)
{
    Node node;
    node.name = pe64 ? "IMAGE_OPTIONAL_HEADER64 (PE32+)" : "IMAGE_OPTIONAL_HEADER32 (PE32)";
    node.offset = optionalOffset;
    const u32 standardSize = pe64 ? kOptionalHeader64Size : kOptionalHeader32Size;
    node.size = sizeOfOptionalHeader >= standardSize ? standardSize : sizeOfOptionalHeader;
    node.comment = pe64
                   ? "PE32+ optional header: 64-bit addresses, 112 bytes of fixed fields + data directories"
                   : "PE32 optional header: 32-bit addresses, 96 bytes of fixed fields + data directories";

    u16 magic = 0;
    readNumber(memory, optionalOffset, 2, magic);
    addNumber(node, memory, "Magic", "WORD", optionalOffset, 2,
              magic == 0x20B ? "IMAGE_NT_OPTIONAL_HDR64_MAGIC (0x20B) - PE32+ (64-bit)"
              : magic == 0x10B ? "IMAGE_NT_OPTIONAL_HDR32_MAGIC (0x10B) - PE32 (32-bit)"
              : "unknown optional header magic (expected 0x10B or 0x20B)");

    addNumber(node, memory, "MajorLinkerVersion", "BYTE", optionalOffset + 2, 1,
              "major version of the linker that produced the image");
    addNumber(node, memory, "MinorLinkerVersion", "BYTE", optionalOffset + 3, 1,
              "minor version of the linker");

    u32 sizeOfCode = 0, sizeOfInitializedData = 0, sizeOfUninitializedData = 0;
    readNumber(memory, optionalOffset + 4, 4, sizeOfCode);
    readNumber(memory, optionalOffset + 8, 4, sizeOfInitializedData);
    readNumber(memory, optionalOffset + 12, 4, sizeOfUninitializedData);
    addNumber(node, memory, "SizeOfCode", "DWORD", optionalOffset + 4, 4,
              "sum of raw sizes of all code sections");
    addNumber(node, memory, "SizeOfInitializedData", "DWORD", optionalOffset + 8, 4,
              "sum of raw sizes of all initialized data sections");
    addNumber(node, memory, "SizeOfUninitializedData", "DWORD", optionalOffset + 12, 4,
              "sum of raw sizes of all uninitialized data sections (.bss)");

    u32 entryPoint = 0, baseOfCode = 0, baseOfData = 0;
    readNumber(memory, optionalOffset + 16, 4, entryPoint);
    readNumber(memory, optionalOffset + 20, 4, baseOfCode);
    image.entryPoint = entryPoint;
    const std::string entryComment = fmt("RVA of the entry point (%s); in this dump: %s",
                                         pe64 ? "PE32+" : "PE32",
                                         image.base ? fmt("0x%llX", static_cast<unsigned long long>(image.base + entryPoint)).c_str()
                                         : "image base + RVA");
    addNumber(node, memory, "AddressOfEntryPoint", "DWORD", optionalOffset + 16, 4, entryComment);
    addNumber(node, memory, "BaseOfCode", "DWORD", optionalOffset + 20, 4,
              "RVA where the code section starts");
    u32 nextOffset = optionalOffset + 24;
    if(!pe64)
    {
        readNumber(memory, optionalOffset + 24, 4, baseOfData);
        addNumber(node, memory, "BaseOfData", "DWORD", optionalOffset + 24, 4,
                  "RVA where the data section starts (PE32 only)");
        nextOffset = optionalOffset + 28;
    }

    //ImageBase: DWORD in PE32, ULONGLONG in PE32+.
    u64 imageBase = 0;
    readNumber(memory, nextOffset, pe64 ? 8 : 4, imageBase);
    image.imageBase = imageBase;
    addNumber(node, memory, "ImageBase", pe64 ? "ULONGLONG" : "DWORD", nextOffset, pe64 ? 8 : 4,
              imageBase == image.base
              ? "preferred load address - equal to the address this dump starts at"
              : fmt("preferred load address; the image is mapped at 0x%llX, so it was relocated "
                    "or this dump does not start at the image base", static_cast<unsigned long long>(image.base)));
    u32 cursor = nextOffset + (pe64 ? 8 : 4);

    u32 sectionAlignment = 0, fileAlignment = 0;
    readNumber(memory, cursor, 4, sectionAlignment);
    readNumber(memory, cursor + 4, 4, fileAlignment);
    image.sectionAlignment = sectionAlignment;
    image.fileAlignment = fileAlignment;
    addNumber(node, memory, "SectionAlignment", "DWORD", cursor, 4,
              sectionAlignment ? fmt("alignment of sections in memory; must be >= FileAlignment and a power of two")
              : "alignment of sections in memory");
    addNumber(node, memory, "FileAlignment", "DWORD", cursor + 4, 4,
              fileAlignment ? "alignment of section data in the file (0x200..0x10000, power of two)"
              : "alignment of section data in the file");
    cursor += 8;

    addNumber(node, memory, "MajorOperatingSystemVersion", "WORD", cursor, 2, "required OS major version");
    addNumber(node, memory, "MinorOperatingSystemVersion", "WORD", cursor + 2, 2, "required OS minor version");
    addNumber(node, memory, "MajorImageVersion", "WORD", cursor + 4, 2, "image version major (user defined)");
    addNumber(node, memory, "MinorImageVersion", "WORD", cursor + 6, 2, "image version minor (user defined)");
    addNumber(node, memory, "MajorSubsystemVersion", "WORD", cursor + 8, 2, "required subsystem major version");
    addNumber(node, memory, "MinorSubsystemVersion", "WORD", cursor + 10, 2, "required subsystem minor version");
    cursor += 12;

    addNumber(node, memory, "Win32VersionValue", "DWORD", cursor, 4, "reserved, must be 0");
    cursor += 4;

    u32 sizeOfImage = 0, sizeOfHeaders = 0;
    readNumber(memory, cursor, 4, sizeOfImage);
    readNumber(memory, cursor + 4, 4, sizeOfHeaders);
    image.sizeOfImage = sizeOfImage;
    image.sizeOfHeaders = sizeOfHeaders;
    addNumber(node, memory, "SizeOfImage", "DWORD", cursor, 4,
              fmt("total size of the image in memory, rounded up to SectionAlignment (0x%X)", sectionAlignment));
    addNumber(node, memory, "SizeOfHeaders", "DWORD", cursor + 4, 4,
              fmt("size of all headers including the section table, rounded up to FileAlignment (0x%X)", fileAlignment));
    cursor += 8;

    u32 checksum = 0;
    readNumber(memory, cursor, 4, checksum);
    image.checksum = checksum;
    addNumber(node, memory, "CheckSum", "DWORD", cursor, 4,
              checksum ? "image checksum (normally 0 for non-driver images)" : "checksum (0 = not computed)");
    cursor += 4;

    u16 subsystem = 0, dllCharacteristics = 0;
    readNumber(memory, cursor, 2, subsystem);
    readNumber(memory, cursor + 2, 2, dllCharacteristics);
    image.subsystem = subsystem;
    image.dllCharacteristics = dllCharacteristics;
    addNumber(node, memory, "Subsystem", "WORD", cursor, 2, subsystemName(subsystem));
    addNumber(node, memory, "DllCharacteristics", "WORD", cursor + 2, 2,
              "image flags: " + dllCharacteristicsText(dllCharacteristics));
    cursor += 4;

    //Stack/heap sizes are DWORD in PE32 and ULONGLONG in PE32+.
    const u32 wordSize = pe64 ? 8 : 4;
    const char* wordType = pe64 ? "ULONGLONG" : "DWORD";
    addNumber(node, memory, "SizeOfStackReserve", wordType, cursor, wordSize, "reserved stack size");
    addNumber(node, memory, "SizeOfStackCommit", wordType, cursor + wordSize, wordSize, "committed stack size");
    addNumber(node, memory, "SizeOfHeapReserve", wordType, cursor + wordSize * 2, wordSize, "reserved heap size");
    addNumber(node, memory, "SizeOfHeapCommit", wordType, cursor + wordSize * 3, wordSize, "committed heap size");
    cursor += wordSize * 4;

    addNumber(node, memory, "LoaderFlags", "DWORD", cursor, 4, "reserved, must be 0");
    cursor += 4;

    u32 numberOfRvaAndSizes = 0;
    readNumber(memory, cursor, 4, numberOfRvaAndSizes);
    image.numberOfRvaAndSizes = numberOfRvaAndSizes;
    addNumber(node, memory, "NumberOfRvaAndSizes", "DWORD", cursor, 4,
              numberOfRvaAndSizes == 16
              ? "number of IMAGE_DATA_DIRECTORY entries (16 is the standard value)"
              : fmt("number of IMAGE_DATA_DIRECTORY entries (0x%X); the standard value is 16", numberOfRvaAndSizes));
    cursor += 4;

    //Data directories (children of the optional header node).
    Node directories;
    directories.name = "IMAGE_DATA_DIRECTORY[16]";
    directories.offset = cursor;
    directories.size = 16 * kDataDirectorySize;
    directories.expanded = false;
    directories.comment = "RVA/size pairs: where the loader finds exports, imports, resources, relocations, "
                          "debug info, TLS, IAT and so on. Entry 4 (Security) is a FILE OFFSET, not an RVA.";
    const u32 capacity = (node.size + optionalOffset) > cursor ? (node.size + optionalOffset - cursor) / kDataDirectorySize : 0;
    u32 directoryCount = numberOfRvaAndSizes;
    if(directoryCount > kMaxDirectories)
        directoryCount = kMaxDirectories;
    if(directoryCount > capacity)
        directoryCount = capacity;
    for(u32 i = 0; i < directoryCount; i++)
    {
        const u32 entryOffset = cursor + i * kDataDirectorySize;
        u32 rva = 0, size = 0;
        if(!readNumber(memory, entryOffset, 4, rva) ||
                !readNumber(memory, entryOffset + 4, 4, size))
        {
            image.truncated = true;
            break;
        }
        Node entry;
        entry.name = fmt("[%u] %s", i, directoryName(i).c_str());
        entry.offset = entryOffset;
        entry.size = kDataDirectorySize;
        std::string comment;
        if(i == 4) //IMAGE_DIRECTORY_ENTRY_SECURITY
        {
            comment = size ? fmt("certificate table: FILE OFFSET 0x%X, size 0x%X (not an RVA)", rva, size)
                      : "certificate table: empty (0/0)";
        }
        else if(rva == 0 || size == 0)
        {
            comment = "empty (0/0)";
        }
        else
        {
            comment = fmt("RVA 0x%X -> VA 0x%llX, size 0x%X (%u bytes)", rva,
                          static_cast<unsigned long long>(image.base + rva), size, size);
            if(sizeOfImage && rva >= sizeOfImage)
                comment += "; RVA is outside SizeOfImage - suspicious";
        }
        addNumber(entry, memory, "VirtualAddress", "DWORD", entryOffset, 4,
                  i == 4 ? "file offset of the certificate table" : "RVA of the directory");
        addNumber(entry, memory, "Size", "DWORD", entryOffset + 4, 4, "size of the directory in bytes");
        entry.comment = comment;
        directories.children.push_back(std::move(entry));
    }
    if(numberOfRvaAndSizes > directoryCount)
        directories.comment += fmt(" (NumberOfRvaAndSizes = %u, but only %u entries fit into SizeOfOptionalHeader)",
                                   numberOfRvaAndSizes, directoryCount);
    node.children.push_back(std::move(directories));
    return node;
}

Node parseSections(const Memory & memory, u32 tableOffset, u32 numberOfSections, Image & image)
{
    Node node;
    node.name = "SECTION TABLE";
    node.offset = tableOffset;
    node.size = 0;
    node.expanded = false;
    node.comment = "IMAGE_SECTION_HEADER[NumberOfSections] - 40 bytes each, right after the optional header";

    u32 count = numberOfSections;
    if(count > kMaxSections)
    {
        count = kMaxSections;
        node.comment += fmt(" (NumberOfSections = %u, showing the first %u)", numberOfSections, count);
        image.truncated = true;
    }
    node.size = count * kSectionHeaderSize;

    for(u32 i = 0; i < count; i++)
    {
        const u32 offset = tableOffset + i * kSectionHeaderSize;
        std::vector<u8> raw(8, 0);
        if(!memory.bytes(offset, 8, raw))
        {
            image.truncated = true;
            break;
        }
        Node section;
        section.name = fmt("[%u] %s", i, sectionNameText(reinterpret_cast<const char*>(raw.data()), 8).c_str());
        section.offset = offset;
        section.size = kSectionHeaderSize;

        addBytes(section, memory, "Name", "BYTE[8]", offset, 8,
                 "8 byte, not null terminated section name");
        section.fields.back().valueText = quoted(raw);
        u32 virtualSize = 0, virtualAddress = 0, sizeOfRawData = 0, pointerToRawData = 0;
        u32 pointerToRelocations = 0, pointerToLinenumbers = 0, characteristics = 0;
        u16 numberOfRelocations = 0, numberOfLinenumbers = 0;
        readNumber(memory, offset + 8, 4, virtualSize);
        readNumber(memory, offset + 12, 4, virtualAddress);
        readNumber(memory, offset + 16, 4, sizeOfRawData);
        readNumber(memory, offset + 20, 4, pointerToRawData);
        readNumber(memory, offset + 24, 4, pointerToRelocations);
        readNumber(memory, offset + 28, 4, pointerToLinenumbers);
        readNumber(memory, offset + 32, 2, numberOfRelocations);
        readNumber(memory, offset + 34, 2, numberOfLinenumbers);
        readNumber(memory, offset + 36, 4, characteristics);

        addNumber(section, memory, "Misc.VirtualSize", "DWORD", offset + 8, 4,
                  "size of the section in memory; if it is 0 the loader uses SizeOfRawData");
        addNumber(section, memory, "VirtualAddress", "DWORD", offset + 12, 4,
                  fmt("RVA of the section; in this dump it starts at 0x%llX",
                      static_cast<unsigned long long>(image.base + virtualAddress)));
        addNumber(section, memory, "SizeOfRawData", "DWORD", offset + 16, 4,
                  "size of the section data in the file, rounded up to FileAlignment");
        addNumber(section, memory, "PointerToRawData", "DWORD", offset + 20, 4,
                  "file offset of the section data (in a memory dump: VirtualAddress + ImageBase)");
        addNumber(section, memory, "PointerToRelocations", "DWORD", offset + 24, 4, "file offset of COFF relocations (objects only)");
        addNumber(section, memory, "PointerToLinenumbers", "DWORD", offset + 28, 4, "file offset of COFF line numbers (objects only)");
        addNumber(section, memory, "NumberOfRelocations", "WORD", offset + 32, 2, "COFF relocations (objects only)");
        addNumber(section, memory, "NumberOfLinenumbers", "WORD", offset + 34, 2, "COFF line numbers (objects only)");
        addNumber(section, memory, "Characteristics", "DWORD", offset + 36, 4,
                  "IMAGE_SCN_* flags: " + sectionCharacteristicsText(characteristics));

        Section info;
        info.name = sectionNameText(reinterpret_cast<const char*>(raw.data()), 8);
        info.virtualSize = virtualSize;
        info.virtualAddress = virtualAddress;
        info.sizeOfRawData = sizeOfRawData;
        info.pointerToRawData = pointerToRawData;
        info.characteristics = characteristics;
        info.characteristicsText = sectionCharacteristicsText(characteristics);
        image.sections.push_back(info);

        std::string comment = fmt("RVA 0x%X-0x%X in memory (size 0x%X); file offset 0x%X",
                                  virtualAddress, virtualAddress + (virtualSize ? virtualSize : sizeOfRawData),
                                  virtualSize ? virtualSize : sizeOfRawData, pointerToRawData);
        if(image.sizeOfImage && virtualAddress + virtualSize > image.sizeOfImage)
            comment += "; extends past SizeOfImage - suspicious";
        section.comment = comment;
        node.children.push_back(std::move(section));
    }
    return node;
}
} // namespace

std::string machineName(u16 machine)
{
    return machineNameImpl(machine);
}

std::string subsystemName(u16 subsystem)
{
    switch(subsystem)
    {
    case 0: return "IMAGE_SUBSYSTEM_UNKNOWN (0) - unknown";
    case 1: return "IMAGE_SUBSYSTEM_NATIVE (1) - driver / native image, no subsystem";
    case 2: return "IMAGE_SUBSYSTEM_WINDOWS_GUI (2) - Windows GUI application";
    case 3: return "IMAGE_SUBSYSTEM_WINDOWS_CUI (3) - console application";
    case 5: return "IMAGE_SUBSYSTEM_OS2_CUI (5) - OS/2 console";
    case 7: return "IMAGE_SUBSYSTEM_POSIX_CUI (7) - POSIX console";
    case 8: return "IMAGE_SUBSYSTEM_NATIVE_WINDOWS (8) - native Win9x driver";
    case 9: return "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI (9) - Windows CE GUI";
    case 10: return "IMAGE_SUBSYSTEM_EFI_APPLICATION (10) - EFI application";
    case 11: return "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER (11) - EFI boot service driver";
    case 12: return "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER (12) - EFI runtime driver";
    case 13: return "IMAGE_SUBSYSTEM_EFI_ROM (13) - EFI ROM";
    case 14: return "IMAGE_SUBSYSTEM_XBOX (14) - Xbox";
    case 16: return "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION (16) - Windows boot application";
    case 17: return "IMAGE_SUBSYSTEM_XBOX_CODE_CATALOG (17) - Xbox code catalog";
    default: return fmt("unknown subsystem (%u)", subsystem);
    }
}

std::string fileCharacteristicsText(u16 characteristics)
{
    static const FlagName flags[] =
    {
        { 0x0001, "RELOCS_STRIPPED" },
        { 0x0002, "EXECUTABLE_IMAGE" },
        { 0x0004, "LINE_NUMS_STRIPPED" },
        { 0x0008, "LOCAL_SYMS_STRIPPED" },
        { 0x0010, "AGGRESSIVE_WS_TRIM" },
        { 0x0020, "LARGE_ADDRESS_AWARE" },
        { 0x0080, "BYTES_REVERSED_LO" },
        { 0x0100, "32BIT_MACHINE" },
        { 0x0200, "DEBUG_STRIPPED" },
        { 0x0400, "REMOVABLE_RUN_FROM_SWAP" },
        { 0x0800, "NET_RUN_FROM_SWAP" },
        { 0x1000, "SYSTEM" },
        { 0x2000, "DLL" },
        { 0x4000, "UP_SYSTEM_ONLY" },
        { 0x8000, "BYTES_REVERSED_HI" },
    };
    const std::string text = decodeFlags(characteristics, flags, sizeof(flags) / sizeof(flags[0]));
    return text.empty() ? "none" : text;
}

std::string dllCharacteristicsText(u16 characteristics)
{
    static const FlagName flags[] =
    {
        { 0x0020, "HIGH_ENTROPY_VA" },
        { 0x0040, "DYNAMIC_BASE (ASLR)" },
        { 0x0080, "FORCE_INTEGRITY" },
        { 0x0100, "NX_COMPAT (DEP)" },
        { 0x0200, "NO_ISOLATION" },
        { 0x0400, "NO_SEH" },
        { 0x0800, "NO_BIND" },
        { 0x1000, "APPCONTAINER" },
        { 0x2000, "WDM_DRIVER" },
        { 0x4000, "GUARD_CF" },
        { 0x8000, "TERMINAL_SERVER_AWARE" },
    };
    const std::string text = decodeFlags(characteristics, flags, sizeof(flags) / sizeof(flags[0]));
    return text.empty() ? "none" : text;
}

std::string sectionCharacteristicsText(u32 characteristics)
{
    static const FlagName flags[] =
    {
        { 0x00000008, "TYPE_NO_PAD" },
        { 0x00000020, "CNT_CODE" },
        { 0x00000040, "CNT_INITIALIZED_DATA" },
        { 0x00000080, "CNT_UNINITIALIZED_DATA" },
        { 0x00000100, "LNK_OTHER" },
        { 0x00000200, "LNK_INFO" },
        { 0x00000800, "LNK_REMOVE" },
        { 0x00001000, "LNK_COMDAT" },
        { 0x00004000, "NO_DEFER_SPEC_EXC" },
        { 0x00008000, "GPREL" },
        { 0x00020000, "MEM_PURGEABLE" },
        { 0x00040000, "MEM_LOCKED" },
        { 0x00080000, "MEM_PRELOAD" },
        { 0x01000000, "LNK_NRELOC_OVFL" },
        { 0x02000000, "MEM_DISCARDABLE" },
        { 0x04000000, "MEM_NOT_CACHED" },
        { 0x08000000, "MEM_NOT_PAGED" },
        { 0x10000000, "MEM_SHARED" },
        { 0x20000000, "MEM_EXECUTE" },
        { 0x40000000, "MEM_READ" },
        { 0x80000000, "MEM_WRITE" },
    };
    std::string text = decodeFlags(characteristics, flags, sizeof(flags) / sizeof(flags[0]));
    //The alignment bits are not single flags: decode them as a value.
    static const char* alignments[] =
    {
        "1 byte", "2 bytes", "4 bytes", "8 bytes", "16 bytes", "32 bytes", "64 bytes",
        "128 bytes", "256 bytes", "512 bytes", "1024 bytes", "2048 bytes", "4096 bytes", "8192 bytes"
    };
    const u32 alignment = (characteristics & 0x00F00000) >> 20;
    if(alignment)
    {
        if(!text.empty())
            text += " | ";
        text += fmt("ALIGN_%s", alignment <= 13 ? alignments[alignment - 1] : "?");
    }
    return text.empty() ? "none" : text;
}

std::string directoryName(u32 index)
{
    static const char* names[] =
    {
        "Export", "Import", "Resource", "Exception", "Security", "BaseReloc",
        "Debug", "Architecture", "GlobalPtr", "TLS", "LoadConfig", "BoundImport",
        "IAT", "DelayImport", "COM descriptor", "Reserved"
    };
    return index < sizeof(names) / sizeof(names[0]) ? names[index] : fmt("Entry %u", index);
}

std::string sectionNameText(const char* rawName, std::size_t rawSize)
{
    std::string name;
    for(std::size_t i = 0; i < rawSize; i++)
    {
        const char c = rawName[i];
        if(c == '\0')
            break;
        name += (c >= 0x20 && c < 0x7F) ? c : '.';
    }
    return name;
}

std::string timestampText(u32 timestamp)
{
    if(timestamp == 0 || timestamp == 0xFFFFFFFF)
        return std::string();
    //Civil from days algorithm (avoids CRT/_gmtime quirks).
    std::int64_t days = static_cast<std::int64_t>(timestamp / 86400);
    std::int64_t seconds = static_cast<std::int64_t>(timestamp % 86400);
    std::int64_t z = days + 719468;
    const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const std::int64_t doe = z - era * 146097;
    const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t y = yoe + era * 400;
    const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const std::int64_t mp = (5 * doy + 2) / 153;
    const std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
    const std::int64_t m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2);
    const std::int64_t hh = seconds / 3600;
    const std::int64_t mm = (seconds % 3600) / 60;
    const std::int64_t ss = seconds % 60;
    return fmt("%04lld-%02lld-%02lld %02lld:%02lld:%02lld", static_cast<long long>(y),
               static_cast<long long>(m), static_cast<long long>(d), static_cast<long long>(hh),
               static_cast<long long>(mm), static_cast<long long>(ss));
}

Image parse(Address base, const Reader & reader)
{
    Image image;
    image.base = base;
    if(!reader)
    {
        image.error = "no memory reader";
        return image;
    }
    const Memory memory{ base, reader };

    std::vector<u8> dosHeader;
    if(!memory.bytes(0, kDosHeaderSize, dosHeader))
    {
        image.error = fmt("cannot read IMAGE_DOS_HEADER (64 bytes) at 0x%llX",
                          static_cast<unsigned long long>(base));
        return image;
    }

    u16 magic = 0;
    u32 lfanew = 0;
    Node dosNode = parseDosHeader(memory, dosHeader, magic, lfanew);
    image.e_lfanew = lfanew;
    image.nodes.push_back(dosNode);

    if(magic != 0x5A4D)
    {
        image.error = fmt("no 'MZ' signature at 0x%llX (e_magic = 0x%04X), so this is not a PE image",
                          static_cast<unsigned long long>(base), magic);
        return image;
    }

    //DOS stub between the DOS header and the NT headers (also holds the 'Rich' header).
    if(lfanew > kDosHeaderSize)
    {
        Node stub;
        stub.name = "DOS STUB";
        stub.offset = kDosHeaderSize;
        stub.size = lfanew - kDosHeaderSize;
        stub.comment = "DOS stub program (and the 'Rich' header the linker writes here). "
                       "Not needed to understand the PE image.";
        std::vector<u8> preview;
        if(memory.bytes(stub.offset, stub.size < 16 ? stub.size : 16, preview))
        {
            stub.fields.push_back(makeField("first bytes", "BYTE[]", stub.offset, stub.size, 0,
                                            hexBytes(preview), "beginning of the DOS stub"));
        }
        stub.expanded = false;
        image.nodes.push_back(std::move(stub));
    }

    if(lfanew < kDosHeaderSize)
    {
        image.error = fmt("e_lfanew = 0x%X is smaller than the DOS header (0x%X) - the NT headers "
                          "pointer is corrupted", lfanew, kDosHeaderSize);
        return image;
    }

    u32 signature = 0;
    if(!readNumber(memory, lfanew, 4, signature))
    {
        image.error = fmt("cannot read the NT headers at 0x%llX (image base + e_lfanew = 0x%llX)",
                          static_cast<unsigned long long>(base + lfanew),
                          static_cast<unsigned long long>(base + lfanew));
        return image;
    }
    if(signature != 0x00004550)
    {
        image.error = fmt("'MZ' found, but no 'PE\\0\\0' signature at image base + e_lfanew "
                          "(0x%llX) - the data at 0x%llX is not a PE header",
                          static_cast<unsigned long long>(base + lfanew),
                          static_cast<unsigned long long>(base));
        return image;
    }

    u16 machine = 0, numberOfSections = 0, characteristics = 0, sizeOfOptionalHeader = 0;
    u32 timeDateStamp = 0, pointerToSymbolTable = 0, numberOfSymbols = 0;
    Node ntNode = parseNtSignatureAndFileHeader(memory, lfanew, signature, machine, numberOfSections,
                   timeDateStamp, pointerToSymbolTable, numberOfSymbols, sizeOfOptionalHeader, characteristics);
    image.machine = machine;
    image.numberOfSections = numberOfSections;
    image.timestamp = timeDateStamp;
    image.fileCharacteristics = characteristics;
    image.sizeOfOptionalHeader = sizeOfOptionalHeader;
    ntNode.size = kNtSignatureSize + kFileHeaderSize + sizeOfOptionalHeader;

    const u32 optionalOffset = lfanew + kNtSignatureSize + kFileHeaderSize;
    u16 optionalMagic = 0;
    if(sizeOfOptionalHeader < 64 || !readNumber(memory, optionalOffset, 2, optionalMagic) ||
            (optionalMagic != 0x10B && optionalMagic != 0x20B && optionalMagic != 0x107))
    {
        image.error = fmt("unusable optional header: Magic = 0x%04X, SizeOfOptionalHeader = 0x%X",
                          optionalMagic, sizeOfOptionalHeader);
        image.nodes.push_back(std::move(ntNode));
        return image;
    }
    if(optionalMagic == 0x107)
    {
        image.error = "IMAGE_ROM_OPTIONAL_HDR_MAGIC (0x107): ROM images are not supported";
        image.nodes.push_back(std::move(ntNode));
        return image;
    }

    const bool pe64 = optionalMagic == 0x20B;
    image.pe64 = pe64;
    image.entryPoint = 0;
    Node optionalNode = parseOptionalHeader(memory, optionalOffset, pe64, sizeOfOptionalHeader, image);
    ntNode.children.push_back(std::move(optionalNode));
    image.nodes.push_back(std::move(ntNode));

    //Sanity notes for the summary line (the image is still accepted).
    auto addNote = [](std::string & text, const std::string & note)
    {
        if(!text.empty())
            text += "; ";
        text += note;
    };
    if(pe64 && machine == 0x014C)
        addNote(image.error, "PE32+ header with an x86 machine type - mismatched header");
    if(!pe64 && machine == 0x8664)
        addNote(image.error, "PE32 header with an AMD64 machine type - mismatched header");

    const u32 sectionTableOffset = optionalOffset + sizeOfOptionalHeader;
    Node sectionsNode = parseSections(memory, sectionTableOffset, numberOfSections, image);
    image.structuresEnd = sectionTableOffset + sectionsNode.size;
    image.nodes.push_back(std::move(sectionsNode));

    //Small consistency checks shown in the summary label / comments.
    if(image.sizeOfHeaders && image.fileAlignment && (image.sizeOfHeaders % image.fileAlignment) != 0)
        addNote(image.error, "SizeOfHeaders is not a multiple of FileAlignment");
    if(image.sizeOfImage && image.sectionAlignment && (image.sizeOfImage % image.sectionAlignment) != 0)
        addNote(image.error, "SizeOfImage is not a multiple of SectionAlignment");

    image.accepted = true;
    return image;
}
}
