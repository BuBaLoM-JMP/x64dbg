#include <windows.h>

// Known instruction stream used by test.txt to exercise the findasm command,
// including bare-mnemonic queries ("jmp") that cannot be assembled. Keep the
// layout stable: the assertions in test.txt refer to these offsets/counts.
// The stream decodes linearly from offset 0 with no gaps.
extern "C" __declspec(dllexport) const unsigned char CodeData[] =
{
    0x90,                               // 0x00 nop
    0xEB, 0x00,                         // 0x01 jmp short +0
    0xE9, 0x00, 0x00, 0x00, 0x00,       // 0x03 jmp rel32
    0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, // 0x08 jmp qword ptr [rip+0]
    0xE8, 0x00, 0x00, 0x00, 0x00,       // 0x0E call rel32
    0x90,                               // 0x13 nop
    0x48, 0x8B, 0x05, 0x00, 0x00, 0x00, 0x00, // 0x14 mov rax, qword ptr [rip+0]
    0xC3,                               // 0x1B ret
    0x90,                               // 0x1C nop
}; // 0x1D bytes total: 3x jmp, 1x call, 3x nop, 1x mov, 1x ret

int main()
{
    Sleep(10);
    return 0;
}
