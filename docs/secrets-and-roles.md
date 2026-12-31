# Secrets and roles

The device is protected by three secrets. Each one gives a role.

| Secret | Role | What it is for |
|---|---|---|
| **User PIN** | user | Signing, and reading the list of keys and their signing public keys. Changing the user PIN |
| **Admin PIN** | admin | Managing keys: make, label and delete. Setting a new user PIN when the old one is lost or blocked |
| **Reset code** | reset | Resetting the try counter of the admin PIN. Erasing the whole device (factory reset) |

A secret is 8 to 64 bytes long, any bytes you can type. The three secrets must all differ.

## Setting up a new device

A new device is **Uninitialized**. It has no secrets, and the commands that need a login are refused until you set them. `info` shows the state.

```
tsigner device.pub init
```

asks for the three secrets, each one twice (so that a typing error cannot lock you out) and sets them. After that the device is **Ready**. See [tsigner.md](tsigner.md) for the exact dialogue.

Store the secrets safely. **The device has no way to show or recover a secret.** The admin PIN and the reset code cannot be changed later. They can only be set again by a factory reset (which erases every key) followed by `init`.

## Which command needs which secret

| Command | Secret |
|---|---|
| `info`, `health`, `entropy`, `noise`, `noise1`, `noise2`, `stream` | No login needed |
| `verify`, `-l`, `-V` | No login needed (they do not even use the device) |
| `init` | No login needed, it sets all three. Works on an Uninitialized device only |
| `passwd` | the current user PIN, then the new one |
| `list`, `pubkey` | the user PIN, or the admin PIN with `-A` |
| `sign` | the user PIN |
| `keygen`, `label`, `delete` | the admin PIN |
| `unblock user` | the admin PIN, then the new user PIN |
| `unblock admin` | the reset code |
| `factory-reset` | the reset code (see below for when none is needed) |
| `login`, `logout` | the one you name |

## How long a login lasts

A login belongs to a session, and a session ends when the program ends. `tsigner` makes one session per run, so every run that needs a secret asks for it.

The admin and the reset login are also limited in time. They end about 60 seconds after the login. A command that comes later is refused with status 36 (`not logged in (the role is missing or has expired)`). With `tsigner` this does not matter, because it logs in right before the command. It matters for a program of your own that holds a session open. Log in again with the secret when you get status 36. The user login lasts for the whole session.

## Wrong secrets and blocking

Every secret allows **10 tries**. Each wrong entry uses one of them and `tsigner` tells you how many are left:

```
wrong user PIN, 9 tries left
```

With one try left the text says `1 try left`. A correct secret sets the counter back to 10 tries. When none are left the secret is **blocked**. A blocked secret is refused (status 32) even if you type it right, until it is unblocked or the device is factory reset (see Unblocking and Factory reset below):

```
the user PIN is BLOCKED (the admin PIN can set a new one: unblock user)
```

If the reply to a login with a wrong secret is lost, the program repeats the login in a new session, and the device counts the repeat too, so one wrong secret can use up to 3 tries. A right secret never uses a try. Do not guess. A script that tries secrets will block the device. Scripts should stop at the first `wrong ... tries left` message.

## Unblocking

| What is lost or blocked | What to do | Command |
|---|---|---|
| The user PIN, blocked or forgotten | The admin PIN sets a new user PIN | `tsigner device.pub unblock user` |
| The admin PIN, blocked | The reset code resets the try counter. The admin PIN stays the same | `tsigner device.pub unblock admin` |
| The admin PIN, forgotten | Nothing helps. It can only be set again by a factory reset | |
| The reset code, blocked | Nothing resets it. The admin PIN can then no longer be unblocked. Keep the admin PIN safe | |

To change the user PIN while you know it, use `passwd`. It asks for the old PIN and for the new one twice, and the device checks the old one first.

## Factory reset

```
tsigner device.pub factory-reset
```

**erases every key and every secret on the device, for good.** Afterwards the device is Uninitialized, and you set it up again with `init`. Signatures that you made earlier stay valid, but the keys that made them are gone.

The program asks you to type `WIPE` first. `-y` skips the question.

It needs the reset code. There are two cases where it needs no login:

- all three secrets are blocked,
- the device reports the state **Tampered** (see `info`). The reset then deletes every slot first.

If the reset code is blocked but the others are not, the reset is refused.

## Giving secrets to tsigner

Secrets are never taken from the command line, because a command line is visible to other users and ends up in the shell history. There are two ways:

1. **The terminal.** The program asks without echo:

   ```
   Enter the admin PIN:
   ```

2. **A file with `-f`.** Useful for scripts. The file must be private, `chmod 600` (the program refuses a file that others can read, on macOS, Linux and FreeBSD). One secret per line:

   | Command | Lines of the file |
   |---|---|
   | `init` | 3: user PIN, admin PIN, reset code |
   | `passwd` | 2: old user PIN, new user PIN |
   | `unblock user` | 2: admin PIN, new user PIN |
   | every other command | the line of the role it needs, or the first line if the file has fewer than three lines |

   `-f -` reads the lines from standard input.

   ```
   chmod 600 secrets.txt
   tsigner -f secrets.txt device.pub list
   ```

   Keep such a file on an encrypted disk, and delete it when you do not need it.
