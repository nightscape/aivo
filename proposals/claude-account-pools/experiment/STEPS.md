# Credential-swap experiments

Goal: find out if aivo can swap Claude subscription accounts in a running
Claude Code session through an aivo-owned `CLAUDE_CONFIG_DIR`, without touching
your normal login.

Run all commands in **bash** (not nu). Set this first:

```bash
cd /private/tmp/claude-501/-Users-martin-Workspaces-ai-aivo/ab6cf47a-6444-4e03-b0e4-ff21af84ba5c/scratchpad/swap-exp
X=./exp.sh
```

The script never prints tokens. It prints only a short hash of each access
token, so you can see which account a store holds. macOS can ask you to allow
`security` to read a keychain item. Click "Allow".

## Experiment 1: Is the credential store separate per CLAUDE_CONFIG_DIR?

1. `$X init`. This backs up your normal login to the keychain entry
   `aivo-exp-backup-global`, creates `cfg-A/` and `cfg-B/`, and records the
   current `Claude Code*` keychain entries.
2. `CLAUDE_CONFIG_DIR=$PWD/cfg-A claude`. Complete the onboarding, run `/login`
   with **subscription A**, then `/exit`.
3. `$X bind A`. Read the result:
   - "NEW keychain entry: 'Claude Code-credentials-…'": **PASS**. The store is
     separate.
   - "file backend": **PASS**. The store is a file in the dir.
   - "GLOBAL entry name" or "No new keychain entry": **FAIL**. The login
     probably replaced your normal login. Run `$X restore-global`, and stop
     here. Experiment 2 is not needed, because the design cannot work on macOS
     without writing the global entry.
4. `CLAUDE_CONFIG_DIR=$PWD/cfg-B claude`. Run `/login` with **subscription B**,
   then `/exit`.
5. `$X bind B`
6. `$X usage`. Both slots must show different token hashes and HTTP 200 with 5h
   and 7d values. Also check that `scopes` contains `user:sessions:claude_code`.
   This scope is necessary for Remote Control.

## Experiment 2: Does a running session use the swapped credentials?

### 2a. Poison test (a clear yes or no)

1. `$X backup`. This copies slot A's credentials to `aivo-exp-backup-A`.
2. In a second terminal: `CLAUDE_CONFIG_DIR=<swap-exp>/cfg-A claude`. Send
   "say hi". This must work.
3. `$X poison`. Slot A's store now holds invalid tokens.
4. Wait **60 s** (the macOS keychain cache is about 30 s). Send "say hi" again
   in the running session.
   - Auth error or login prompt: **the session reads the store again**. PASS.
   - Normal answer: the session keeps the token in memory. Wait 5 more minutes
     and try again. If it still answers, the result is **FAIL**.
5. `$X restore`. Then `/exit` the session and start it again, to make sure that
   slot A works.

### 2b. Real swap to account B

1. `$X usage`. Write down the 5h values of A and B.
2. Start the session: `CLAUDE_CONFIG_DIR=<swap-exp>/cfg-A claude`.
3. `$X swap`. Slot A's store now holds account B.
4. Wait 60 s. In the running session, ask for work that uses many tokens, for
   example "read every file in ~/Workspaces/ai/aivo/src/services/*router*.rs
   and summarize each one" (use Opus).
5. `$X usage`. **PASS** if B's 5h value went up and A's value did not. The
   values have 1% steps, so a small prompt can show no change. If needed,
   repeat step 4.
6. `/exit`, then `$X restore`.

Note: after 2b, account B's refresh token can exist in two places. If Claude
Code refreshed it during the test, `cfg-B` has an old token and needs a new
`/login`. This is the refresh-token race that a real implementation must
handle.

## Cleanup

`$X cleanup` deletes the `cfg-A`/`cfg-B` keychain entries, both backups, the
config dirs and the state. It does not delete `Claude Code-credentials`, your
normal login. If your normal `claude` shows the wrong account, run
`$X restore-global` **before** `cleanup`.

## What to send back

The output of `bind A`, `bind B`, the first `usage`, and PASS/FAIL for 2a and
2b.
