# The PKCS#11 module: reference

This page describes what the PKCS#11 module shows to an application: the token and its sessions, the key objects, the mechanism, what the module refuses and the errors it returns. How to install and configure it is in the [setup guide](pkcs11.md).

In PKCS#11 a slot is a device: each connected TectroSigner PQ is one PKCS#11 slot with one token. The 32 places for keys inside the device are called key slots on this page. The key slot number is the CKA_ID of the two objects of its key.

## What the module is and is not

- It follows PKCS#11 3.2 (it also answers as 3.0 and 2.40, for programs that ask for the older function list).
- Every connected device is one token. The user PIN is the only login. There is no security officer login.
- Each key of the device is shown as a private key object and a public key object, both ML-DSA-87. The private key can sign. It can never be read or exported.
- It signs with `CKM_ML_DSA` and verifies with it. It also gives random numbers from the device.
- It is **read only**. It cannot make, import, change or delete a key, and it cannot change a PIN or a reset code. Those tasks stay in `tsigner` (see [tsigner.md](tsigner.md)), and the module refuses them with a standard error, see [What is refused](#what-is-refused-and-why).

## Tokens, sessions and login

- **One slot for each device.** The numbers of the slots are assigned in the order the devices were first seen (the first scan sorts them by serial), they start at 1, and they are not the same from run to run. Name a token by its serial, not by its slot number. In a PKCS#11 URI that is `serial=<serial>`.
- **Plug and unplug.** A device that is unplugged stays in the list as a slot without a token. When it comes back it has the same slot number. A session that was open when the cable was pulled is lost (every call except closing it returns `CKR_DEVICE_REMOVED`), and the program has to open a new session and log in again.
- **Sessions** are read only. A read-write session is refused with `CKR_TOKEN_WRITE_PROTECTED`.
- **Login.** `C_Login` with `CKU_USER` and the user PIN (8 to 64 bytes). The login belongs to the token, so it counts for every session of the program. A login whose reply is lost is repeated in a new session, up to 3 tries in all. A right PIN uses no try. A wrong PIN uses one of the 10 tries, and when only its reply is lost the repeat is counted again, so one wrong PIN can use up to 3. The status of the device (wrong, blocked) is never repeated. The the token flags tell the program how many are left: `CKF_USER_PIN_COUNT_LOW` (2 or 3 left), `CKF_USER_PIN_FINAL_TRY` (1 left) and `CKF_USER_PIN_LOCKED` (none, see [secrets-and-roles.md](secrets-and-roles.md) for how a PIN is unblocked). Closing the last session logs out.
- **How long a session and a login last.** The module has no admin role, so the 60 second life of the admin and reset roles does not touch it: the user login lasts as long as the session. A lost session (bus reset, sleep of the computer, a reset or power loss of the device) is replaced by the library on the next call, and then the login is gone. The call returns `CKR_USER_NOT_LOGGED_IN` and the token is logged out, so call `C_Login` again. If the port is gone, calls return `CKR_DEVICE_REMOVED`. After a failed health test of the device, `C_GenerateRandom` returns `CKR_DEVICE_ERROR` and a new session cannot be opened until the device is power cycled. The details are in [library.md](library.md#sessions-and-logins).
- **No key is visible before the login.** The device gives out the list of its keys and the public keys only to a logged in user, so a search before `C_Login` finds nothing. After the login both objects of every key are found.

## The key objects

Every used key slot of the device gives two objects. Empty and damaged key slots show nothing.

| Attribute | Private key object | Public key object |
|---|---|---|
| `CKA_CLASS` | `CKO_PRIVATE_KEY` | `CKO_PUBLIC_KEY` |
| `CKA_KEY_TYPE` | `CKK_ML_DSA` | `CKK_ML_DSA` |
| `CKA_PARAMETER_SET` | `CKP_ML_DSA_87` | `CKP_ML_DSA_87` |
| `CKA_ID` | one byte, the key slot number (0 to 31) | the same |
| `CKA_LABEL` | the label of the key (up to 32 bytes) | the same |
| `CKA_UNIQUE_ID` | the SHA-256 of the signing public key, in lower case hex (the number that `tsigner` prints) | the same |
| `CKA_TOKEN`, `CKA_LOCAL` | true | true |
| `CKA_PRIVATE` | true | false |
| `CKA_SIGN` | true | not present |
| `CKA_VERIFY` | false | true |
| `CKA_SENSITIVE`, `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE` | true | not present |
| `CKA_EXTRACTABLE`, `CKA_MODIFIABLE`, `CKA_COPYABLE`, `CKA_DESTROYABLE`, `CKA_DERIVE`, `CKA_ALWAYS_AUTHENTICATE` | false | false (where it exists) |
| `CKA_VALUE` | cannot be read (`CKR_ATTRIBUTE_SENSITIVE`) | the 2,592 bytes of the signing public key |
| `CKA_PUBLIC_KEY_INFO` | the DER `SubjectPublicKeyInfo` of the signing public key | the same |

- **The id and the label** are the same on the two objects of a key, which is how programs pair them. The label is the label of the key slot, so it is not necessarily unique. The id is unique on the token. In a PKCS#11 URI: `pkcs11:serial=<serial>;id=%1f;type=private`.
- A key keeps its object handle as long as it stays in its key slot. When a key is replaced by another one in the same key slot, a signature with the old object is refused with `CKR_KEY_HANDLE_INVALID`, and the next search shows the new key.
- There are no certificates and no other objects.

```sh run
pkcs11-tool --module "$MODULE" -L
pkcs11-tool --module "$MODULE" -M
pkcs11-tool --module "$MODULE" --login -O
```

```text
Available slots:
Slot 0 (0x1): TectroSigner PQ USB device 1234abcd5678ef90
  token label        : TectroSigner PQ 1234abcd5678ef90
  token manufacturer : TectroLabs L.L.C.
  token model        : TectroSigner PQ
  token flags        : login required, rng, token initialized, PIN initialized, readonly
  hardware version   : 1.0
  firmware version   : 1.0
  serial num         : 1234abcd5678ef90
  pin min/max        : 8/64
  uri                : pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90
Using slot 0 with a present token (0x1)
Supported mechanisms:
  ML-DSA, keySize={2592,2592}, hw, sign, verify
Using slot 0 with a present token (0x1)
Logging in to "TectroSigner PQ 1234abcd5678ef90".
Please enter User PIN: 
Private Key Object; ML-DSA-87
  label:      archive key
  ID:         00
  Usage:      sign
  Access:     sensitive, always sensitive, never extractable, local
  Allowed mechanisms: ML-DSA
  Unique ID:  1111111111111111111111111111111111111111111111111111111111111111
  uri:        pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90;id=%00;object=test%20key;type=private
Public Key Object; ML-DSA-87
  Value:      06546bb23263d06f4462cef837536c678d67724367008a86af04be4db07722d4
              9b806144a6c78447d7eb5522c06da73091f0fbb50d0fa809907c420749aa3405
              ...
  label:      archive key
  ID:         00
  Usage:      verify
  Access:     local
  Allowed mechanisms: ML-DSA
  Unique ID:  1111111111111111111111111111111111111111111111111111111111111111
  uri:        pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90;id=%00;object=test%20key;type=public
Private Key Object; ML-DSA-87
  label:      release-key
  ID:         31 (0x1f)
  Usage:      sign
  Access:     sensitive, always sensitive, never extractable, local
  Allowed mechanisms: ML-DSA
  Unique ID:  2222222222222222222222222222222222222222222222222222222222222222
  uri:        pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90;id=%1f;object=release-key;type=private
Public Key Object; ML-DSA-87
  Value:      abfaaf6c25d25c3aa281882699685bfe292397ed8757a09b0683fffb5f779dcd
              f2db028c7778f477a7eaca7b3c8ed962994ff3f3000d18eea0cd653efa5f40ac
              ...
  label:      release-key
  ID:         31 (0x1f)
  Usage:      verify
  Access:     local
  Allowed mechanisms: ML-DSA
  Unique ID:  2222222222222222222222222222222222222222222222222222222222222222
  uri:        pkcs11:model=TectroSigner%20PQ;manufacturer=TectroLabs%20L.L.C.;serial=1234abcd5678ef90;token=TectroSigner%20PQ%201234abcd5678ef90;id=%1f;object=release-key;type=public
```

The firmware version is the version that the device reports. The hardware version is always 1.0 for TectroSigner PQ, in the token information and in the slot information, whether or not the device has been read yet. (The device in this example holds two keys, so the list has four objects. `pkcs11-tool` shows the objects of all slots. The 2,592 bytes of each public key value are cut to two lines here.)

## The mechanism and the signing calls

### The mechanism

The module offers one mechanism, `CKM_ML_DSA` (named `ML-DSA` by `pkcs11-tool`), with the key size 2,592 bytes (the size of the signing public key). It signs and verifies the **message** you give it. A signature is 4,627 bytes.

The optional parameter is the structure `CK_SIGN_ADDITIONAL_CONTEXT` (a hedge type, a context string and its length). Without a parameter it is the same as a zero structure.

| Parameter | What the module does |
|---|---|
| none, or all zero | signs with an empty context |
| `CKH_HEDGE_PREFERRED` or `CKH_HEDGE_REQUIRED` | signs. The device always signs hedged (every signature is different, even for the same message and key) |
| `CKH_DETERMINISTIC_REQUIRED` | refused with `CKR_MECHANISM_PARAM_INVALID`, the device cannot make a deterministic signature |
| a context string of 1 to 255 bytes | signs with it. The signature verifies only with the same context |
| a context longer than 255 bytes, or a length without a pointer | refused with `CKR_MECHANISM_PARAM_INVALID` |
| any hedge type, when verifying | ignored |

A signature with a context string does not verify with `tsigner verify`, which uses the empty context. Check it with the same context in another program (OpenSSL: `-pkeyopt hexcontext-string:...`).

### Multi part signing and verifying

PKCS#11 3.2 lets `CKM_ML_DSA` sign in one part (`C_Sign`) or in several (`C_SignUpdate` and `C_SignFinal`), and verify in one part (`C_Verify`) or in several through `C_VerifySignatureInit`, `C_VerifySignatureUpdate` and `C_VerifySignatureFinal`, where the signature is given at the start. The module has all of these, and `C_VerifySignature` as well (one part, with the signature of `C_VerifySignatureInit`).

**`C_VerifyUpdate` with `C_VerifyFinal` is a deliberate extension.** The standard does not define it for this mechanism. The module takes these calls as the kryoptic software token does, because `pkcs11-tool` uses them to verify every file of more than 1,024 bytes.

Each part goes straight into the hash that makes the digest, so nothing is collected in memory and there is no limit on the size of the message. `C_SignFinal` sends only the finished digest to the device, and checks the signature before it returns it. A single part call and a multi part operation cannot be mixed in one operation (`CKR_OPERATION_ACTIVE`), and the two ways of verifying cannot be mixed either: after `C_VerifySignatureInit` only the `C_VerifySignature` calls end the operation, and after `C_VerifyInit` only `C_Verify`, `C_VerifyUpdate` and `C_VerifyFinal` do (`CKR_OPERATION_NOT_INITIALIZED` for the others). `C_VerifySignatureInit` with no mechanism ends an active operation, as the standard says.

### Every signature is checked

Before a signature is returned, the module verifies it against the signing public key of the key. A signature that does not verify is never returned: the call fails with `CKR_DEVICE_ERROR` and nothing is written into your buffer. If the key in the key slot is not the key that the object stood for when you started the operation, the call fails with `CKR_KEY_HANDLE_INVALID`.

### From your own program

Load the module file with `dlopen` (`LoadLibrary` on Windows), call `C_GetInterface` (or `C_GetFunctionList`) to get the function list, and use the functions through it. The module exports only these three functions. The sequence for a signature is `C_Initialize`, `C_GetSlotList`, `C_OpenSession` (with `CKF_SERIAL_SESSION` and no `CKF_RW_SESSION`), `C_Login`, `C_FindObjectsInit` with a template (`CKA_CLASS` private key, `CKA_ID`), `C_FindObjects`, `C_FindObjectsFinal`, `C_SignInit` with `CKM_ML_DSA`, `C_Sign`, `C_Logout`, `C_CloseSession`, `C_Finalize`. The programs `pkcs11_conformance_test` and `pkcs11_live_test` of the source tree show it in C++.

A program that forks must call `C_Initialize` again in the child. A device session cannot be shared between two processes, so the module does not claim the fork safe interface flag.

## What is refused and why

| Call | Answer | Why |
|---|---|---|
| `C_InitToken`, `C_InitPIN`, `C_SetPIN` | `CKR_TOKEN_WRITE_PROTECTED` | PINs are set and changed with `tsigner` (`init`, `passwd`, `unblock`) |
| `C_CreateObject`, `C_CopyObject`, `C_DestroyObject`, `C_SetAttributeValue`, `C_GenerateKey`, `C_GenerateKeyPair` | `CKR_TOKEN_WRITE_PROTECTED` | keys are made, labelled and deleted with `tsigner`, which asks for the admin PIN |
| a read-write session | `CKR_TOKEN_WRITE_PROTECTED` | the token has nothing that a program may write |
| `C_Login` as security officer | `CKR_USER_TYPE_INVALID` | there is no security officer, the admin PIN and the reset code belong to `tsigner` |
| a deterministic signature | `CKR_MECHANISM_PARAM_INVALID` | the device signs hedged |
| `CKM_HASH_ML_DSA` and its variants | `CKR_MECHANISM_INVALID` | the module signs the message, not a hash of it. Hash the data in your program and sign the message, or sign the data as it is |
| `CKM_ML_DSA_KEY_PAIR_GEN` and every other mechanism | `CKR_MECHANISM_INVALID` | it is not offered |
| `C_SeedRandom` | `CKR_RANDOM_SEED_NOT_SUPPORTED` | the random numbers come from the device |
| encrypt, decrypt, digest, sign and verify with recovery, wrap, unwrap, derive, encapsulate, the message based functions, `C_LoginUser`, the asynchronous functions, saving and restoring an operation | `CKR_FUNCTION_NOT_SUPPORTED` | the token does not do these |
| `C_GetFunctionStatus`, `C_CancelFunction` | `CKR_FUNCTION_NOT_PARALLEL` | as the standard says |

## Errors you may see

| `CKR_` | When | What to do |
|---|---|---|
| `CKR_PIN_INCORRECT` | a wrong PIN | one of the 10 tries is used. Check the PIN before you try again, and do not let a program repeat it |
| `CKR_PIN_LOCKED` | the PIN is blocked | unblock it with `tsigner` (see [secrets-and-roles.md](secrets-and-roles.md)) |
| `CKR_PIN_LEN_RANGE` | a PIN shorter than 8 or longer than 64 bytes | nothing was sent to the device, so no try was used |
| `CKR_USER_PIN_NOT_INITIALIZED` | the device is new and has no user PIN | set it up with `tsigner init` |
| `CKR_USER_NOT_LOGGED_IN` | signing before the login, or the login ended (also when the module opened a new session after a communication error, the login is gone then) | call `C_Login` again |
| `CKR_DEVICE_ERROR` | the device did not answer, the port is busy, the device is in an error state, or a signature did not verify | see [Troubleshooting](pkcs11.md#troubleshooting) |
| `CKR_DEVICE_REMOVED` | the device was unplugged while a session was open | plug it in, open a new session |
| `CKR_TOKEN_NOT_PRESENT` | the slot is known but its device is unplugged | plug it in |
| `CKR_KEY_HANDLE_INVALID` | the key was replaced or deleted, or no login yet | search for the key again |
| `CKR_FUNCTION_NOT_SUPPORTED`, `CKR_TOKEN_WRITE_PROTECTED` | see the table above | |
