/* The types and helpers Ghidra's C assumes. */
typedef unsigned char undefined, undefined1, byte, uchar;
typedef unsigned short undefined2, ushort, word;
typedef unsigned int undefined4, uint, dword;
typedef unsigned long ulong;
typedef unsigned long long undefined8, ulonglong, qword;
typedef long long longlong;
typedef _Bool bool;
/* From Ghidra's library signatures for routines named after C library ones. */
typedef __SIZE_TYPE__ size_t;
typedef char *__gnuc_va_list;
typedef unsigned int in_addr_t;
typedef struct in_addr { in_addr_t s_addr; } in_addr;
#define true 1
#define false 0
/* Calls through `code *` pass whatever arguments the caller has. `long` so an n64 pointer comes back whole. */
typedef long code();
