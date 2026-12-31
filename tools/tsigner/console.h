/*
 * Copyright 2026 TectroLabs L.L.C.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License in the file LICENSE or at
 * http://www.apache.org/licenses/LICENSE-2.0
 */
#pragma once

#include <cstdio>
#include <string>

namespace tsigner {

/* The text channel of tsigner. The messages normally go to standard output. With divert() the real standard output is
 * kept for data (-o /dev/stdout and stream) and the messages go to standard error, or nowhere with quiet. Errors always
 * go to standard error. */
class Console {
public:
    Console();
    ~Console();
    Console(const Console &) = delete;
    Console &operator=(const Console &) = delete;

    /* Keeps the real standard output for data. Returns false if that fails. */
    bool divert(bool quiet);

    /* The same, with the data going to file descriptor fd instead of standard output (for tests). */
    bool divert_to(int fd, bool quiet);

    /* For tests: the messages go to this stream (nullptr discards them). */
    void set_messages(FILE *f) { msg_ = f; }

    void say(const char *fmt, ...)
#if defined(__GNUC__)
            __attribute__((format(printf, 2, 3)))
#endif
            ;

    /* An output file of -o. "/dev/stdout" is the saved standard output and never the path, so the data does not start at
   * offset 0 of a redirected file and never goes through the text channel. Returns nullptr on failure. */
    FILE *open_data(const std::string &path);

    /* The real standard output as a binary stream (for stream), or nullptr when divert() was not called. */
    FILE *open_stdout_data() { return open_data("/dev/stdout"); }

    bool diverted() const { return data_fd_ >= 0; }

private:
    FILE *msg_;
    int data_fd_ = -1;
};

}  // namespace tsigner
