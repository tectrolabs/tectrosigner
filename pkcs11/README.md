# The PKCS#11 module

The source of the PKCS#11 module for TectroSigner PQ. How to install and use it is in the [setup guide](../docs/pkcs11.md), and what it offers to an application is in the [reference](../docs/pkcs11-reference.md). This page is for people who change the code.

## Files

| File | What it holds |
|---|---|
| `src/entry.cpp` | The functions of the standard, the function lists and the three exported functions |
| `src/function_names.inc` | One line for each function of the standard, and how the module answers it |
| `src/module.h`, `src/module.cpp` | The tokens, the sessions, the login and the connection to the devices |
| `src/objects.cpp` | The key objects, the search, the attributes, signing and verifying |
| `src/config.cpp`, `src/config.h` | The configuration file and the key files |
| `src/provider.cpp`, `src/provider.h` | Where the devices come from (the system, or a fake in the tests) |
| `src/log.cpp`, `src/log.h` | The optional log file |
| `src/branding.h` | Every name that a user of the module sees |
| `exports/` | The lists of the exported symbols for each system |
| `tests/` | The tests. `rig.h` has the fake devices that most of them use |

## Notes for the code

- The PKCS#11 header leaves four lower case macros defined (`attribute_count`, `context_data_length`, `key_ptr` and `templ`). Do not use these names for variables or parameters.
- A session has at most one search, one signing and one verifying operation. The lock of the operations is `Session::op_mu`. The lock of a device is `Token::dev_mu`, and the module lock `Module::mu_` is never held during device I/O.
- The log never holds a PIN or a key. Its lines are covered by `tests/log_test.cpp`, so a change of their text shows up in the tests.
