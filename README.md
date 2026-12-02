# Sinty Crypto

Login and file encryption for Sinty OS. User files are encrypted with a key kept
in the TPM (the machine's security chip), unlocked by the user's PIN. A recovery
key covers a forgotten PIN or a reset TPM. `pam_sinty` authenticates the login with
this key in place of a Unix password.

Sinty OS has no `/etc/shadow`: a PIN is checked by unsealing the key from the TPM,
not by matching a stored hash. A disk read on another machine has nothing to forge
a login with, and the TPM throttles repeated wrong PINs.

## Components

- `sintykey/`: the `sintykey` command, the single place that handles key material:
  provisioning, PIN checks and changes, recovery, security keys, the
  bootloader lock and the dm-verity toggle.
- `sintykey-tpm/`: `sintykey-tpm`, which seals and unseals the key in the TPM. See
  [sintykey-tpm/README.md](sintykey-tpm/README.md).
- `core/`: key generation, the recovery code and the software seal, shared by
  the command and the library.
- `libsintykey/`: the same operations as a C library, `libsintykey.so.1` and
  `libsintykey.a`, with `libsintykey.h` and a Vala binding.
- `pam_sinty/`: the PAM module. A correct PIN unseals the key and starts the
  session, in place of pam_unix in greetd, login, lock and polkit. On a device
  joined to a domain, a user unknown here or created by sinty-domaind signs in
  with the domain password: sinty-domaind checks it, and the home is sealed
  with that password in place of a PIN. When the password was changed
  elsewhere, the module asks for the previous one once and re-seals the home.
- `settings/`: the paths and policies fixed at build time, such as where the
  sealed keys live and whether provisioning needs a TPM. A program that runs
  inside PAM takes none of them from the environment.

## Build

```sh
make
make test
make install DESTDIR=...
```

Requires the [Foundation](https://github.com/mirkobrombin/foundation-lang) SDK
and the `foundation` package tool, libpam with its headers, and OpenSSL 3.2 or
later for libcrypto.

## License

GPL-3.0-only, see [LICENSE](LICENSE). Contributions under the [CLA](CLA.md).

## Use of Generative AI

Maintainers may use generative AI tools as assistants while working on sinty-crypto. Non-trivial assisted commits disclose the tool, model, and scope of the work.

AI tools may assist with code comments, documentation, repetitive code, and issue triage. Maintainers make project decisions and review every assisted change before it is merged.

Use these trailers for non-trivial assisted commits:

```plain
Assisted-by: <tool>:<model-version>
AI-Scope: <what the tool generated and the prompt or a short prompt summary>
```

Single-line completions, renames, and formatting changes do not need trailers.

Coding agents must also follow [AGENTS.md](AGENTS.md) before changing files,
creating commits, or opening pull requests.
