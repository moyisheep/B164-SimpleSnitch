// Forced prelude: must be included before anything else in every TU.
// Guarantees winsock2.h wins over winsock.h and keeps windows.h lean.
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
