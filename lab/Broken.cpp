// The real program with a service entry point that always fails. Upgrade rollback test only.
#include <winsock2.h>
#include <windows.h>
static BOOL refuse(const SERVICE_TABLE_ENTRYW*) { return FALSE; }
#undef StartServiceCtrlDispatcherW
#define StartServiceCtrlDispatcherW refuse
#include "Guard.cpp"
