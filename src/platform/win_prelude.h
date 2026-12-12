// Forced prelude: must be included before anything else in every TU.
// Guarantees winsock2.h wins over winsock.h, keeps windows.h lean,
// and makes the WinDivert 2.2 declarations visible everywhere.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "windivert.h"