#include <windows.h>

// Minimal debuggee for the assembler integration test. The test allocates
// executable memory in this process and checks the bytes produced by the
// "asm" command, i.e. the complete GUI/command -> bridge -> dbg -> xasm path.
int main()
{
    Sleep(30000);
    return 0;
}
