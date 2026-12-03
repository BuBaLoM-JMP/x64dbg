#include <windows.h>

// The heuristics analysis must classify unreachable, instruction-like bytes as
// dead code. This tiny function is placed in its own executable section, is
// never called and has no relocation, pointer, export or unwind entry pointing
// to it. It is intentionally built from a classic prologue/epilogue so the
// evidence score is high:
//   push rbp; mov rbp, rsp; mov eax, 0x1337; pop rbp; ret; int3...
#pragma section(".dead", read, execute)
extern "C" __declspec(allocate(".dead")) const unsigned char g_heuristics_dead_code[] =
{
    0x55,                  // push rbp
    0x48, 0x89, 0xE5,      // mov rbp, rsp
    0xB8, 0x37, 0x13, 0x00, 0x00, // mov eax, 0x1337
    0x5D,                  // pop rbp
    0xC3,                  // ret
    0xCC, 0xCC, 0xCC       // padding after the terminator
};

int main()
{
    return 0;
}
