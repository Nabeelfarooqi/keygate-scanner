# Keygate

Keygate checks for exposed payment credentials, database service keys, and private keys at commit time. Install it once in a local Git repository. On each normal commit it checks exactly what Git is about to save. A match stops the commit and shows the file, line and rule. The scanner runs locally with Python 3.11+ and Git.

## Install on Windows

Clone the tool into its own directory. In PowerShell:

```powershell
$tool = Join-Path $env:USERPROFILE 'keygate'
git clone https://github.com/Nabeelfarooqi/keygate-scanner.git $tool
```

Open PowerShell **in the local application repository you want to protect**, such as your invoice app checkout. Inspect its currently tracked content and then enable the hook:

```powershell
$keygate = Join-Path $env:USERPROFILE 'keygate\keygate.py'
py -3 -I $keygate audit
py -3 -I $keygate install
py -3 -I $keygate status
```

Git may ask you to sign in to the account that owns the private Keygate repo. The scanner stays in its own checkout so changing branches in the protected application does not replace the check. The hook applies to this Git checkout's normal commit workflow. To remove it run `py -3 -I $keygate uninstall`. If you use an existing hook manager, add `python -I /absolute/path/to/keygate.py staged` to its pre-commit step and propagate the exit status. On macOS/Linux use `python3` in place of `py -3`.

## What it actually blocks

| Rule | What triggers it |
| --- | --- |
| Stripe secret or restricted key | A literal with the test or live secret/restricted prefix and a token-shaped suffix |
| Stripe webhook signing secret | A webhook secret prefix followed by a token-shaped suffix |
| Supabase secret | A token with the server-only secret key format |
| Supabase legacy service-role token | A signed-shaped compact JWT whose decoded payload declares the service role |
| PEM or OpenSSH private key | A supported private-key header |

A Stripe publishable key, Supabase publishable or anonymous key, public SSH key, or an environment-variable reference does not trigger the corresponding private-key rule. Matching runs offline. It cannot establish whether a token is valid, revoked or owned by you. A clean scan covers only the implemented formats.

[Stripe key types](https://docs.stripe.com/keys) · [Supabase key types](https://supabase.com/docs/guides/api/api-keys)

## Respond to a finding

1. Open the file at the reported line on your machine. The output omits matched values and redacts filenames containing a recognized secret pattern.
2. Replace a hardcoded credential with an environment-variable reference. Keep the real value in the deployment platform's secret settings or your untracked local environment. Stage the corrected file.
3. Run `py -3 -I $keygate staged`. A successful check allows a normal commit. A rejected commit preserves your staged and working changes. If the key previously reached GitHub, a build log or another person, revoke or rotate it with the provider and update the dependent app. Removing a line does not revoke a credential.

## What each check covers

| Command | Data examined |
| --- | --- |
| `staged` | Entire staged blobs for added or changed paths. Reads Git's index, including partial staging. Deleted paths have no new blob to scan. |
| `audit` | Entire current tracked index, including unchanged tracked files. This is the first check to run on an existing repo. |
| `tree --revision HEAD` | Entire tree at one committed revision, even if the working files have since changed. |
| `install`, `status`, `uninstall` | Manage the local pre-commit hook. An existing third-party pre-commit hook or custom hooks path is preserved. |

For a redacted JSON report use `tree --revision HEAD --json` or `audit --json`. Record the revision separately with `git rev-parse HEAD` if auditing a committed tree. The scan returns 0 on a pass, 1 for findings and 2 when it cannot complete. Files over 8 MiB, selected submodules and other coverage errors stop the check. These checks inspect Git blob bytes with limited text encoding support. Archives, obfuscated material, general-purpose passwords, historical commits outside the selected tree, untracked local files and remote repositories require other coverage. Git LFS pointers describe objects stored elsewhere. Symlink blobs contain target paths.

## Add a check on GitHub

The local hook can be skipped and each fresh clone needs its own installation. For shared repositories, run the included composite action from a trusted immutable Keygate commit. A failed check can block merging when the destination branch requires that check. The remote check happens after the code reaches GitHub. Keep the local hook for earlier prevention.

Use `git -C $env:USERPROFILE\keygate rev-parse HEAD` after reviewing the release to obtain the full commit ID. In the consuming project's workflow, check out the code with read-only permissions, set up Python 3.11 or later and run Keygate. Replace `REVIEWED_FULL_COMMIT_SHA` below with that ID. The private Keygate repository must permit Actions access by that repository.

```yaml
name: Credential check
on: [pull_request, push]
permissions:
  contents: read
jobs:
  credential-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - uses: Nabeelfarooqi/keygate-scanner@REVIEWED_FULL_COMMIT_SHA
```

## Verify and learn

Run `py -3 -m unittest discover -s tests -v` from the Keygate checkout. The acceptance tests create a disposable Git repository, install the same hook used in normal operation, stage a never-issued private-shaped value, and attempt an actual commit. They compare the commit IDs before and after the rejection. A public value and an environment reference then pass. Separate tests cover partial staging, baseline audits and keeping unrelated hooks. A firewall, Docker, a Raspberry Pi and an always-on PC are unnecessary for this workflow.

To tune the project yourself, read `keygate/rules.py` for detection policy, `keygate/git_scan.py` for Git object handling, `keygate/hooks.py` for enforcement, and `tests/test_acceptance.py` for the before-and-after measurement. An independent way to measure your work is to take another credential family you actually use, document its official formats, and add one private case plus one permitted public case to the tests before implementing the rule.
