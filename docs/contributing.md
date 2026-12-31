# Contributing: style guide

This page describes how code and documentation are written in this repository. The aim is code that an engineer who has never seen the project can read and trust. Follow it for every change, and when you touch a file, bring the part you touch up to it.

## Comments

- Explain why, not what. A comment gives a constraint, a reason that is not obvious, or a way the code can fail. If the code is clear without it, leave the comment out.
- Do not repeat the code. `i++; /* increment i */` helps nobody.
- Do not write about the history of the code. No version numbers of the project, no "was changed", "as before", "now", no names of people, boards, machines or other products, and no reasons that only make sense to someone who was there. The commit message is the place for history.
- Keep a comment short. One line is the normal size, three lines is the usual maximum. A longer explanation belongs in the header of the file, or in a page of `docs/`, written as prose.
- Write full sentences in plain language. Say "the device" and not "it", when "it" could be two things. Name units in the text or in the name (`timeout_ms`).
- A comment above a declaration is a sentence about the thing. A comment at the end of a line is a short phrase. Use `/* ... */` for both. Use `//` only for commented-out lines while you work, and never commit them.

## Length

- A line has at most 120 columns. `clang-format` decides how code is wrapped. Comments are wrapped by hand to the same limit.
- A function should fit on one screen, about 40 lines. Above 60 lines, split it. A function does one thing, and its name says which one.
- A file that holds more than one subject is split by subject. A test file covers one part of the library.

## Documenting the public API

Everything in `include/` is public API. Each class, function, enumeration and constant has a documentation comment in the header, in this form:

```cpp
/**
 * Signs a message with the key in a slot and verifies the signature before it returns it.
 *
 * @param slot     the slot, 0 to 31
 * @param message  the data to sign, of any length
 * @param context  an optional context string, at most 255 bytes
 * @return the signature (4,627 bytes) and the signing public key it was checked against
 * @throws Error(DeviceStatus) when the device refuses, with the status in status()
 * @throws BadSignatureError when the signature does not verify, nothing is returned then
 * @throws std::invalid_argument when the slot is out of range or the context is too long
 * Thread safety: safe to call from several threads, calls are served one at a time.
 */
SignResult sign(int slot, ByteView message, ByteView context = ByteView());
```

- Start with one sentence that says what the function does. Add a second sentence only for what a caller can get wrong.
- Describe a parameter when its meaning or its limits are not clear from the name and the type.
- Say what is returned, and every exception that the caller can expect, with the condition.
- State the thread safety of every class once, and of a function when it differs.
- A function that exists only for tests does not belong in `include/`. Put it in a header of the `detail` or `testing` kind and say so.
- A numeric value that a caller sees (a status, a size, a limit) has a named constant or an enumeration, and the documentation uses the name.

## Naming

- Namespaces and files are lower case. Types are `CamelCase`. Functions and variables are `snake_case`. Constants are `kCamelCase` with the unit as the last word (`kSecretMinBytes`, `kAuthTimeoutMs`). Enumerators are `CamelCase`. Macros are `UPPER_CASE` and start with `TS_` or `TECTROSIGNER_`.
- Member variables of a class end with an underscore. A plain `struct` of data has no underscores.
- A name says what a thing is, not how it is built. `public_key`, not `pk_buf`.
- Use one word for one idea everywhere: `device`, `slot`, `serial`, `session`. Do not use `token` for a device, except in the PKCS#11 module, where the standard calls it that.
- Times carry the unit: `_ms` for milliseconds, `_s` for seconds. Sizes carry `_bytes` or `_count`.
- Accessors are `size()` and `data()`, as in the standard library.
- The name of a test says what it checks (`test_login_after_wrong_pin`).

## Formatting

- The file `.clang-format` in the root holds the rules, based on the Google style with these rules:
  - Indent by 4 spaces, never tabs. A line that continues a statement is indented by 8 spaces, and `public:`, `private:` and `protected:` stand flush with the `class` line.
  - Put an empty line before every class, struct, enum and function definition, also the first one after other code.
  - Never put the body of an `if`, `for` or `while` on the line of its condition. The body goes on the next line.
  - Every body of an `if`, `else`, `for` and `while` has braces, also when it is one statement. `clang-format` adds them (`InsertBraces`).
  - The opening brace stays on the same line, and pointers are written `Type *name`.
- Run `clang-format -i` on every file you change, and commit the result. Do not mix formatting changes with other changes in one commit.
- `.clang-format-ignore` lists the files that are left alone: the vendored PKCS#11 header and files made of tables of known values.
- Includes are in groups with a blank line between them: the matching header, then the standard library, then other libraries, then headers of this project.
- Every source file starts with the license header. CMake files and scripts too.

## Functions

- Return a value or throw. Use exceptions for errors that a caller cannot avoid, and return values for normal outcomes (a signature that does not verify returns `false`).
- A function does not print, unless it is in a tool. The library has no printing, no prompts and no global state.
- Pass what a function needs and nothing else. A function with more than four parameters takes a struct.
- Do not copy code. When the same five lines appear twice, give them a name.

## Tests

- Every behaviour has a test, and every fixed defect has a test that fails without the fix.
- The tests use the model of the device in `tests/fake_device.h`, so they need no hardware. A test that needs a device is named `live_*` and is not part of `ctest`.
- One test function checks one subject. A test function is at most 60 lines. Use a table for many similar cases.
- A check message says what is expected, so that a failure can be read without the source: `"a wrong PIN leaves 9 tries"`.
- A test does not depend on the time of day, the network, the order of other tests or files outside its own temporary folder.
- Shared helpers (the check functions, temporary folders, the key set-up) live in one header and are not copied.

## Documentation

- Write for a reader who wants to do something. Second person, present tense, short sentences, one idea in each.
- Start every page with what it covers. Put the commands first and the explanation after them.
- Show real output. An example in the docs is run against the program, and it is changed when the program changes.
- Use the same words as the program prints. Call the product TectroSigner PQ and the program `tsigner`.
- No marketing words, no promises about the future, and no statements about what was or was not tested. A limit is stated as a fact (`Windows has no ctest run for the command line tests`).
- A page is at most a few hundred lines. When it grows beyond that, split it by task.
