# Copyright 2026 TectroLabs L.L.C.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may obtain a copy of the License in the file LICENSE or at
# http://www.apache.org/licenses/LICENSE-2.0

# Compiler and linker options that make memory errors harder to exploit. Every option is tried first with the compiler
# and linker of this build and is used only where they accept it, so an unusual toolchain still builds. The options apply
# to every target of this tree (the library, tsigner, the PKCS#11 module and the tests). Include this file before the
# first target is made.
#
#   stack protector, stack clash protection, and the control flow protection of x86
#   _FORTIFY_SOURCE (level 3 where the toolchain has it, else 2) in optimized builds only
#   format string warnings
#   position independent executables (ASLR), and on ELF systems a read only relocation table and immediate binding
#
# TECTROSIGNER_STATIC_PROGRAMS builds tsigner as a static program, which has neither ASLR nor RELRO (see building.md).

include(CheckCXXSourceCompiles)
include(CheckPIESupported)

if(MSVC)
  return()
endif()

# One probe: the options go to the compiler and the linker, and a warning is an error, so that an option that the
# compiler only ignores is not taken for a supported one.
function(tectrosigner_probe result_var source)
  set(CMAKE_REQUIRED_FLAGS "${ARGN}")
  set(CMAKE_REQUIRED_LINK_OPTIONS ${ARGN})
  set(CMAKE_REQUIRED_QUIET TRUE)
  check_cxx_source_compiles("${source}" ${result_var}
    FAIL_REGEX "argument unused|unrecognized|unsupported|not supported|cannot be specified|ignoring|ignored")
  set(${result_var} ${${result_var}} PARENT_SCOPE)
endfunction()

set(TS_PROBE_MAIN "int main() { return 0; }")
# A copy of a size that the compiler cannot see, which uses the fortified functions.
set(TS_PROBE_FORTIFY "
#include <cstring>
#include <cstdlib>
int main(int argc, char **argv) { char b[16]; std::memcpy(b, argv[0], static_cast<size_t>(argc)); return b[0]; }")
set(TS_PROBE_FORTIFY3 "
#include <cstring>
#include <cstdlib>
#if defined(__GLIBC__) && !__GLIBC_PREREQ(2, 33)
#error level 3 needs glibc 2.33
#endif
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 12
#error level 3 needs GCC 12
#endif
int main(int argc, char **argv) { char b[16]; std::memcpy(b, argv[0], static_cast<size_t>(argc)); return b[0]; }")

set(TS_HARDEN_COMPILE "")
set(TS_HARDEN_LINK "")

tectrosigner_probe(TS_HAS_STACK_PROTECTOR "${TS_PROBE_MAIN}" -Werror -fstack-protector-strong)
if(TS_HAS_STACK_PROTECTOR)
  list(APPEND TS_HARDEN_COMPILE -fstack-protector-strong)
endif()

# The compiler of Apple accepts the option and ignores it, so it is not tried there.
if(NOT APPLE)
  tectrosigner_probe(TS_HAS_STACK_CLASH "${TS_PROBE_MAIN}" -Werror -fstack-clash-protection)
endif()
if(TS_HAS_STACK_CLASH)
  list(APPEND TS_HARDEN_COMPILE -fstack-clash-protection)
endif()

# The control flow protection is for x86 (Intel CET). It is not tried on Apple systems and other processors.
if(NOT APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86)$")
  tectrosigner_probe(TS_HAS_CF_PROTECTION "${TS_PROBE_MAIN}" -Werror -fcf-protection)
endif()
if(TS_HAS_CF_PROTECTION)
  list(APPEND TS_HARDEN_COMPILE -fcf-protection)
endif()

tectrosigner_probe(TS_HAS_FORMAT_SECURITY "${TS_PROBE_MAIN}" -Werror -Wformat -Wformat-security)
if(TS_HAS_FORMAT_SECURITY)
  list(APPEND TS_HARDEN_COMPILE -Wformat -Wformat-security)
endif()

# _FORTIFY_SOURCE works only with optimization, so it is switched on for the optimized configurations. The probe is
# optimized too. The distribution may define it already, so it is undefined first.
tectrosigner_probe(TS_HAS_FORTIFY3 "${TS_PROBE_FORTIFY3}" -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
tectrosigner_probe(TS_HAS_FORTIFY2 "${TS_PROBE_FORTIFY}" -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
if(TS_HAS_FORTIFY3)
  set(TS_FORTIFY_LEVEL 3)
elseif(TS_HAS_FORTIFY2)
  set(TS_FORTIFY_LEVEL 2)
else()
  set(TS_FORTIFY_LEVEL 0)
endif()

if(NOT WIN32)
  tectrosigner_probe(TS_HAS_RELRO "${TS_PROBE_MAIN}" -Werror -Wl,-z,relro,-z,now)
  if(TS_HAS_RELRO)
    list(APPEND TS_HARDEN_LINK -Wl,-z,relro,-z,now)
  endif()
endif()

add_compile_options(${TS_HARDEN_COMPILE})
if(TS_FORTIFY_LEVEL GREATER 0)
  add_compile_options("$<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>" "$<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=${TS_FORTIFY_LEVEL}>")
endif()
add_link_options(${TS_HARDEN_LINK})

# Position independent executables, where the toolchain supports them (CMake adds -fPIE and -pie to the programs).
check_pie_supported(LANGUAGES CXX)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

message(STATUS "Hardening: ${TS_HARDEN_COMPILE} fortify=${TS_FORTIFY_LEVEL} link=${TS_HARDEN_LINK} pie=${CMAKE_CXX_LINK_PIE_SUPPORTED}")
