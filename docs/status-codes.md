# Status codes

Every answer of the device starts with a status byte. 0 is success. `tsigner` prints a refusal as the name of the command, the number and the text:

```
keygen: status 36 (not logged in (the role is missing or has expired))
```

The name is the command that you ran, also when the command takes other steps inside. For example `tsigner sign` reads the public key of the slot first, and a refusal of that step still starts with `sign:`. `delete` of a locked slot unlocks it first and says `delete:` too.

The library gives the same text with `tectrosigner::status_text(int)`. A number that is not in the tables below prints as `unknown status`.

## Success and random data

| Status | Text | What it means and what to do |
|---|---|---|
| 0 | success | The command worked |
| 4 | frequency test failure | The frequency test of the random source failed |
| 5 | RCT failure, noise source 1 | The repetition count test of noise source 1 failed |
| 6 | RCT failure, noise source 2 | The repetition count test of noise source 2 failed |
| 7 | APT failure, noise source 1 | The adaptive proportion test of noise source 1 failed |
| 8 | APT failure, noise source 2 | The adaptive proportion test of noise source 2 failed |
| 10 | startup frequency test failure | The frequency test that runs at power-up failed |
| 11 | random source failure | A health test of the random source failed during this command. Run `tsigner health` to see the specific status, then unplug the device and plug it in again. If it happens again, contact TectroLabs |

**For all of them:** unplug the device, plug it in again and, if the failure comes back, do not use the device and contact TectroLabs. Nothing but a restart of the device (unplug and plug in again) whose tests at power-up pass clears a failure. The software cannot clear it. After the restart, `tsigner device.pub health` shows `health status: 0 (success)`.

**When each status appears and what the device does then.**

- **4 and 10** are found only by the tests at power-up, so they never happen in the middle of a session. With them, no session can be opened at all. Every `tsigner` command ends with `the device refused the session: frequency test failure` (or `startup frequency test failure`) and exit code 1, and so does `tsigner health`.
- **5 to 8** can happen during a session, for example in the middle of a download (`tsigner` prints `block 3: device status 5 (RCT failure, noise source 1), no data` and ends with exit code 1). A program that keeps its session open can still use `info`, `health`, `logout` and `unlock`, and `list` and `pubkey` when its role is held already. These fail with the status and change nothing: every login (even with the right secret, no try of the secret is counted and nothing waits), `sign`, `keygen`, `label`, `delete` of a slot that holds a key, `passwd`, `unblock`, and `init` and `factory-reset` on a Ready device. A new session cannot be opened, so the next `tsigner` command ends with `the device refused the session`, as for 4 and 10.
- **11** is never kept by the device. It can appear in one reply, when the failure happens during that command. Later replies carry the specific status, 5 to 8. Run `tsigner health` to see it. When no session can be opened, the refusal of the session carries the status.

## Connection and session

These answers are sent as a plain status byte, before or outside an encrypted session. Normally you see them only when the host software and the device do not fit, or when something other than the device is on the port.

| Status | Text | What it means and what to do |
|---|---|---|
| 22 | invalid size | The message had a size the device does not accept. Check that `-p` names the device and not another serial port |
| 23 | invalid type | The message was of a kind the device does not know. The same check |
| 27 | unsupported protocol version | The program and the device speak different versions. Use the `tsigner` that fits the firmware, see `info` for the protocol version |
| 28 | no session | The device has no session with you. The session ended (it ends after three damaged messages in a row), or none was made. Start the program again |

## Commands and arguments

| Status | Text | What it means and what to do |
|---|---|---|
| 24 | invalid payload size | A command was sent with data of the wrong length. A program of your own has a bug in the arguments |
| 25 | KEM error | The key exchange of the session did not work. Run it again, and check that you use the device key file (`device.pub`) of this device |
| 29 | unknown command | The firmware does not know the command. It may be older than the program |
| 30 | internal error | The device failed on its own. Unplug it, plug it in and run the command again. If it repeats, contact your supplier |
| 33 | bad argument (a length outside 8 to 64, equal secrets, a slot above 31 or a bad label) | A secret must be 8 to 64 bytes. The three secrets must differ. A slot is 0 to 31. A label is at most 32 bytes of valid UTF-8 text |
| 34 | the device state does not allow this command | The device is in a state in which the command makes no sense. For example `init` on a device that is set up, or a login on a device that is Uninitialized. Run `info` to see the state |
| 35 | storage error | The device could not store the change. Unplug it, plug it in, run `info`, and contact your supplier if it repeats. Do not run the command again and again |

## Secrets and roles

| Status | Text | What it means and what to do |
|---|---|---|
| 31 | wrong secret | The secret was wrong. The program shows how many of the 10 tries are left. Stop and check the secret before you try again |
| 32 | secret blocked | No tries are left. See Unblocking in [secrets-and-roles.md](secrets-and-roles.md) |
| 36 | not logged in (the role is missing or has expired) | The command needs a role that is not logged in. The admin and reset logins end about 60 seconds after they were made. Log in again |

## Keys

| Status | Text | What it means and what to do |
|---|---|---|
| 37 | the slot is locked (unlock it first) | A key is deleted only after it is unlocked. `tsigner delete` does that by itself, a program of your own calls the unlock first |
| 38 | the slot is empty | There is no key in this slot. `tsigner device.pub list` shows the slots that hold keys |
| 39 | the slot is in use (a key is there already) | `keygen` works only in an empty slot. Choose another slot, or delete the key if you really want to replace it |
| 40 | the slot is damaged (delete it) | The data of the slot is not usable. `tsigner device.pub delete <slot>` cleans it, and then you can make a new key |

## Self-test at power-up

The device tests its algorithms every time it gets power. If one fails, the device is locked until it is powered again.

| Status | Text |
|---|---|
| 41 | the power-up self-test failed: ML-DSA-87 (the device is locked until it is power cycled) |
| 42 | the power-up self-test failed: AES-256-GCM (the device is locked until it is power cycled) |
| 43 | the power-up self-test failed: SHA-256 (the device is locked until it is power cycled) |
| 44 | power-up self-test failed (internal check) |
| 45 | the power-up self-test failed: SHAKE-256 (the device is locked until it is power cycled) |
| 46 | the power-up self-test failed: ML-KEM-1024 (the device is locked until it is power cycled) |

Unplug the device, wait a few seconds and plug it in. If the same status comes back, the device is faulty. Do not use it, and contact your supplier.

| Status | Text |
|---|---|
| 47 | this unit is not set up for customer use. Contact TectroLabs. |

Status 47 is the answer to `init`. The device refuses `init` because the unit was not finished at the factory. It is not a fault, and plugging it in again does not change it. Contact TectroLabs.

## Errors that are not statuses

Some failures happen before the device can answer. `tsigner` prints a message without a number:

| Message | Cause |
|---|---|
| `no answer. The device sends nothing to a frame it cannot open ...` | Wrong device key file (`device.pub`) for this device |
| `the device refused the session: status N (text)` | The device refused to open the session. The status says why, for example 27 for a protocol version that it does not support (see the table above) |
| `cannot open <port>: ...` | The port does not exist, you may not use it (see [installing.md](installing.md)), or another program holds it (`the port is busy`) |
| `no TectroSigner PQ device ...` | The device is not found, see [device-key-file.md](device-key-file.md) |
| `wrong user PIN, 9 tries left` | A wrong secret (status 31 with the tries) |
