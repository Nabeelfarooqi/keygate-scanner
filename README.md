# Keygate

Keygate stops you from committing a secret key to Git. It checks exactly what Git is about to save, blocks the commit if it finds a key, and shows where the key is without printing it.

[![Checks](https://github.com/Nabeelfarooqi/keygate-scanner/actions/workflows/check.yml/badge.svg)](https://github.com/Nabeelfarooqi/keygate-scanner/actions/workflows/check.yml)

```console
$ git commit -m "Add payments"
Keygate BLOCKED | 1 files checked | 1 findings
  "src/pay.js"  line 3  stripe-secret
Remove the sensitive value, stage the correction and run the check again.
```

## Why it matters

A small invoicing site needs server keys for Stripe (payments) and Supabase (customer data). Anyone holding those keys can act as the site. Once a key reaches GitHub, deleting the line isn't enough, because the old commit still has it.

## What it finds

- Stripe secret, restricted and webhook keys
- Supabase secret keys
- Older Supabase service-role tokens, by decoding the token and reading its role
- Private key files (RSA, EC, OpenSSH and others)

Public keys, such as Stripe publishable keys and Supabase anonymous tokens, are allowed through. It does not look for passwords or other companies' keys, and it can't tell whether a key still works.

## Use it

You need Python 3.11 or later and Git. There is nothing else to install.

```bash
git clone https://github.com/Nabeelfarooqi/keygate-scanner.git ~/keygate
cd your-project
python3 ~/keygate/keygate.py install
```

Every normal commit in that project is now checked.

| Command | What it checks |
| --- | --- |
| `staged` | What the next commit will save (the hook runs this) |
| `audit` | Every file Git tracks now |
| `history` | Every version of every file on every branch, plus commit messages |
| `tree --revision HEAD` | One commit |

Run `history` before you make a private repository public. It finds keys that were deleted later and names the commit that added each one:

```console
$ python3 ~/keygate/keygate.py history
Keygate BLOCKED | 4 file versions and messages checked | 1 findings
  "src/pay.js"  line 3  stripe-secret  added in d7d99572cb
Deleting the line does not remove it from old commits. Go to the provider and revoke the key.
```

## Design choices

- **It reads Git's staged copy, not your files.** You can stage a key and then clean up the file on disk. A scanner that reads the disk would miss it.
- **It never prints the key.** Reports show the file, line and rule. A file name that contains a key is hidden too.
- **An unfinished scan is never a pass.** Missing files, shallow clones and files over 8 MiB return an error code.
- **It leaves other hooks alone.** If the project already has a pre-commit hook, Keygate refuses to replace it.
- **It works offline.** Nothing is sent anywhere.

A local hook can be skipped with `git commit --no-verify`, so Keygate also runs as a GitHub Action.

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests create real Git repositories, install the hook and try to commit made-up keys. GitHub runs them on Linux and Windows. Keygate also scans its own full history on every push.

[The guide](docs/guide.md) covers Windows setup, what to do when a key is found, and the GitHub Action.
