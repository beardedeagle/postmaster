# Quick start

This page launches a command with values from an encrypted `.env` file.

## Audience quickstart

Encrypt a dotenv file, provision its private key, and launch a command with
Postmaster.

## Prerequisites

- Rust 1.100.1 or newer (`rustup`, stable)
- [dotenvx CLI](https://github.com/dotenvx/dotenvx) (or any tool producing
  the same ECIES format) for encrypting secrets
- postmaster built from source (or from the Nix flake)

## Step 1: Author secrets

Create a `.env` file and encrypt it with the example values below. Use values
you can disclose in these commands because shell history and process arguments
can expose them.

```console
$ mkdir -p secrets
$ dotenvx set DATABASE_URL 'postgres://user:pass@localhost:5432/myapp' \
    -f secrets/.env.production
$ dotenvx set API_TOKEN 'secret-token-here' \
    -f secrets/.env.production
```

The `.env.production` file now contains encrypted values. It is safe to
commit to git — the ciphertext is public, the private key is the real
secret.

```ini
DOTENV_PUBLIC_KEY="0x04a1b2c3..."
DATABASE_URL="encrypted:BGAAAAAADWzz..."
API_TOKEN="encrypted:BGAAAAAADWyy..."
```

## Step 2: Provision keys

Postmaster needs the private key to decrypt the values. `dotenvx set`
above wrote it to a `.env.keys` file alongside your env file:

```console
$ cat secrets/.env.keys
DOTENV_PRIVATE_KEY_PRODUCTION=a1b2c3d4e5f6...
```

> **dotenvx version note:** the CLI changes across releases. Older
> versions exposed the private key through a `dotenvx keys` subcommand
> (since removed); current versions write it to the `.env.keys` file
> next to your env file, and the value may be quoted or unquoted
> depending on version. Treat the `.env.keys` file as the durable
> source — copy the `DOTENV_PRIVATE_KEY_*` value from it.

Place the keys file on the host (Linux):

```console
$ sudo install -d -m 0700 /var/lib/postmaster
$ sudo install -m 0400 /dev/stdin /var/lib/postmaster/.env.keys <<'EOF'
DOTENV_PRIVATE_KEY_PRODUCTION="a1b2c3d4e5f6..."
EOF
```

Ownership matters: `KeyRing::load` requires the keys file to be owned
by the effective uid of the loading process, so `chown` it to the
service user (or run the file-owning step as that user) — a root-owned
keys file fails closed for a service running as a normal user.

On macOS, you can also use the keychain. The recommended path is
`postmaster setup`, which seeds keychain items interactively; the
equivalent by hand is `security add-generic-password` *without* `-w`,
which prompts for the value:

```console
$ security add-generic-password -a DOTENV_PRIVATE_KEY_PRODUCTION \
    -s postmaster
```

Avoid `-w "<hex>"`: it puts the private key in the process argv,
visible to every process on the host via `ps`.

## Step 3: Create exec.json

The `exec.json` config selects inputs, key sources, and projection mode.
You supply the command to launch separately after `--`:

```json
{
  "mode": "env",
  "env_files": ["/path/to/.env.production"],
  "keys": [
    {"file": "/var/lib/postmaster/.env.keys"}
  ]
}
```

See the [Launcher contract](../reference/launcher-contract.md) for all
config fields and modes.

## Step 4: Validate config

```console
$ postmaster exec --config exec.json --check
```

This validates the config shape without decrypting, reading key
material, or launching anything. Use it in CI.

To verify key sources are accessible on the host without decrypting:

```console
$ postmaster setup --config exec.json --recheck
```

## Step 5: Launch

```console
$ postmaster exec --config exec.json -- /usr/bin/env
DATABASE_URL=postgres://user:pass@localhost:5432/myapp
API_TOKEN=secret-token-here
```

Postmaster decrypts the values, exports them as environment variables, and
replaces the launcher with `/usr/bin/env`, which prints them. In a deployment,
systemd or launchd runs Postmaster with your service command instead.

```mermaid
flowchart TB
    cfg["exec.json"]
    env["encrypted .env"]
    keys[".env.keys"]
    pm["postmaster exec"]
    child["your binary"]

    cfg --> pm
    env --> pm
    keys --> pm
    pm -->|decrypt and inject| child
    pm -.->|execvp| child
```

## Next steps

- [CLI reference](../reference/cli.md) — all commands, flags, and exit
  codes
- [Launcher contract](../reference/launcher-contract.md) — the full
  `exec.json` specification
- [Threat model](../architecture/threat-model.md) — what postmaster
  protects and what it cannot prevent
