/* The types and helpers Ghidra's C assumes. */
typedef unsigned char undefined, undefined1, byte, uchar;
typedef unsigned short undefined2, ushort, word;
typedef unsigned int undefined4, uint, dword;
typedef unsigned long ulong;
typedef unsigned long long undefined8, ulonglong, qword;
typedef long long longlong;
typedef _Bool bool;
#define true 1
#define false 0
/* Calls through `code *` pass whatever arguments the caller has. */
typedef int code();
