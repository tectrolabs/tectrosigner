# Random data: entropy, noise and stream

The device delivers random data in blocks of 16,000 bytes. None of these commands needs a secret.

| Command | What you get | Use it for |
|---|---|---|
| `entropy` | The random data of the device | Everything that needs random numbers: keys, nonces, tests of the output |
| `noise` | Raw noise data of the device | Compliance and entropy assessments that ask for the raw data |
| `noise1`, `noise2` | The raw noise of each of the two noise sources on its own | The same, one source at a time |
| `stream` | `entropy` without end, on standard output | Tests that need very much data, for example many gigabytes or terabytes |

`noise`, `noise1` and `noise2` are for testing. Raw noise is not meant to be used as random numbers in an application, use `entropy` for that.

## Taking a sample

`-n` is a number of blocks and `-b` is an exact number of bytes. They are not used together.

```
tsigner -n 100 -o sample.bin device.pub entropy           # 100 blocks, 1,600,000 bytes
tsigner -b 1M -o noise.bin device.pub noise               # 1,048,576 bytes
tsigner -b 1G -o big.bin device.pub entropy               # 1,073,741,824 bytes
tsigner -b 1000000 -o noise1.bin device.pub noise1        # 1,000,000 bytes
```

`K`, `M`, `G` and `T` are powers of 1024. Without a suffix the number is bytes. The last block is cut so that the file has exactly the size you gave.

The program prints the start of every block when you do not write to a file, which is a quick check that the device answers:

```
$ tsigner device.pub entropy
block 0: 16000 bytes, first 16: 6257ca7d1fd321e6b7e4ad6b69610f10
```

The throughput is about half a megabyte per second, so plan for about 30 minutes per gibibyte. With `-s` and `-o` the program prints the speed of your device at the end of the download (see [tsigner.md](tsigner.md)).

## The health test

The device runs health tests on its noise sources. If a test fails, it stops delivering data and returns a status that names the test (see [status-codes.md](status-codes.md)), for example `frequency test failure` or `RCT failure, noise source 1`. `tsigner` ends the command with exit code 1 and tells you.

```
$ tsigner device.pub health
health status: 0 (success)
```

For a long test run, run `health` before and after, and keep the output with the test report.

## stream

```
tsigner device.pub stream | <test program>
```

`stream` writes data to standard output until you press Ctrl-C or the reader closes the pipe. Both are normal ends and give exit code 0. The messages go to standard error. `stream` prints no statistics, and it refuses `-s`.

It refuses to write to a terminal, takes no `-n`, `-b`, `-o` or `-s`, and stops with exit code 1 if the health test fails. To measure the speed, download a file with `-s`.

To take a fixed amount from a stream with standard tools, let the reader close the pipe:

```
tsigner device.pub stream | head -c 10737418240 > ten-gib.bin
```

## Examples with common test tools

These tools are not part of TectroSigner PQ. The commands are examples. Check the documentation of your version of each tool.

**ent** (a quick look at a file):

```
tsigner -b 100M -o sample.bin device.pub entropy
ent sample.bin
```

**dieharder** (reads from a pipe):

```
tsigner device.pub stream | dieharder -a -g 200
```

**rngtest** (the FIPS 140-2 block tests, from rng-tools):

```
tsigner device.pub stream | rngtest -c 10000
```

**PractRand**:

```
tsigner device.pub stream | RNG_test stdin64 -multithreaded
```

**NIST SP 800-90B** assessments (`ea_non_iid`, `ea_iid`) take a file. Take the file with `noise`, `noise1` or `noise2`, and choose the symbol size that your assessment plan names:

```
tsigner -b 1M -o noise1.bin device.pub noise1
tsigner -b 1M -o noise2.bin device.pub noise2
```

A statistical test that looks at many results will show a few that are near the edge of the range by chance. That is expected for random data. Judge the whole result, and repeat a test with new data before you draw a conclusion from one result.

## Several devices

Each device is separate. Give each its own device key file (`device.pub`), and run the commands one after the other or in separate processes. A serial port can be used by one program at a time.
