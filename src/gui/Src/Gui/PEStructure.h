#pragma once

//PE (Portable Executable) structure parser used by the "PE structures" tab in the
//dump panel of the CPU window. It is deliberately Qt-free: the widget passes a
//memory reader callback, so the very same code can be exercised on a file in a
//standalone harness and on live debuggee memory.
//
//Field layouts and constants follow the Windows SDK (winnt.h):
//  IMAGE_DOS_HEADER            64 bytes
//  IMAGE_FILE_HEADER           20 bytes
//  IMAGE_OPTIONAL_HEADER32     224 bytes (+ data directories)
//  IMAGE_OPTIONAL_HEADER64     240 bytes (+ data directories)
//  IMAGE_DATA_DIRECTORY         8 bytes
//  IMAGE_SECTION_HEADER        40 bytes
//
//The parser works with the *mapped* layout of an image (what a debugger sees at the
//image base): headers are mapped 1:1, so e_lfanew keeps its file offset meaning, and
//section tables sit at "PE signature + 4 + 20 + SizeOfOptionalHeader".

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace pe
{
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using Address = std::uint64_t;

//Reads `size` bytes at `va` into `dest`. Returns false when the memory is not readable.
using Reader = std::function<bool(Address va, void* dest, std::size_t size)>;

//One scalar (or byte array) field of a PE structure.
struct Field
{
    std::string name;       //e.g. "e_lfanew"
    std::string type;       //e.g. "DWORD" or "BYTE[8]"
    u32 offset = 0;         //offset from the image base (what the dump shows)
    u32 size = 0;           //size in bytes
    u64 value = 0;          //raw little-endian value (low `size` bytes)
    std::string valueText;  //formatted value, e.g. "0x000000F8 (248)"
    std::string comment;    //human readable meaning / decoded flags
};

//A PE structure (or a group such as the data directories or a single section).
struct Node
{
    std::string name;       //e.g. "IMAGE_OPTIONAL_HEADER64"
    std::string comment;    //what this structure is
    u32 offset = 0;         //offset from the image base
    u32 size = 0;           //bytes covered by this structure/group
    std::vector<Field> fields;
    std::vector<Node> children;
    bool expanded = true;   //initial expansion state in the tree
};

struct Section
{
    std::string name;
    u32 virtualSize = 0;
    u32 virtualAddress = 0;
    u32 sizeOfRawData = 0;
    u32 pointerToRawData = 0;
    u32 characteristics = 0;
    std::string characteristicsText;
};

struct Image
{
    bool accepted = false;      //true when the memory really parses as a PE image
    bool pe64 = false;          //PE32+ (IMAGE_OPTIONAL_HEADER64)
    std::string error;          //why the image was not accepted (empty on success)
    Address base = 0;           //image base (address the user selected)

    u16 machine = 0;
    u16 subsystem = 0;
    u16 dllCharacteristics = 0;
    u16 fileCharacteristics = 0;
    u32 entryPoint = 0;         //RVA
    u32 sizeOfImage = 0;
    u32 sizeOfHeaders = 0;
    u32 numberOfSections = 0;
    u32 numberOfRvaAndSizes = 0;
    u64 imageBase = 0;          //ImageBase field from the optional header
    u32 checksum = 0;
    u32 sectionAlignment = 0;
    u32 fileAlignment = 0;
    u32 timestamp = 0;
    u32 sizeOfOptionalHeader = 0;
    u32 e_lfanew = 0;

    std::vector<Section> sections;
    std::vector<Node> nodes;
    u32 structuresEnd = 0;      //end offset of everything that was parsed
    bool truncated = false;     //some structure could not be read completely
};

//Short names for well known enum values (IMAGE_FILE_MACHINE_*, IMAGE_SUBSYSTEM_*,
//IMAGE_FILE_*, IMAGE_DLLCHARACTERISTICS_*, IMAGE_SCN_*).
std::string machineName(u16 machine);
std::string subsystemName(u16 subsystem);
std::string fileCharacteristicsText(u16 characteristics);
std::string dllCharacteristicsText(u16 characteristics);
std::string sectionCharacteristicsText(u32 characteristics);
std::string directoryName(u32 index);
std::string sectionNameText(const char* rawName, std::size_t rawSize);
std::string timestampText(u32 timestamp);

//Parses the PE image mapped at `base`. Never throws; on unusable memory the result
//has accepted == false and a human readable error.
Image parse(Address base, const Reader & reader);
}
