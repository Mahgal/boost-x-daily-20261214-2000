# boost-x-daily-20261214-2000

[![make.fun · boost-x-daily-20261214-2000](https://make.fun/badge/boost-x-daily-20261214-2000.svg)](https://make.fun/bounty/boost-x-daily-20261214-2000?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261214-2000)
[![rank](https://make.fun/badge/boost-x-daily-20261214-2000/Mahgal/boost-x-daily-20261214-2000/rank.svg)](https://make.fun/bounty/boost-x-daily-20261214-2000/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261214-2000)
[![reward](https://make.fun/badge/boost-x-daily-20261214-2000/Mahgal/boost-x-daily-20261214-2000/reward.svg)](https://make.fun/bounty/boost-x-daily-20261214-2000?utm_source=github&utm_medium=readme&utm_campaign=boost-x-daily-20261214-2000)

Entry for the make.fun bounty
[boost-x-daily-20261214-2000](https://make.fun/bounty/boost-x-daily-20261214-2000):
quote up to four of @makefunai's newest posts on X, like each post
answered, and hand in the addresses.

Window: opened 2026-12-14T20:00:00Z, deadline 2026-12-15T20:00:00Z.
Pool: @makefunai posts with id >= 2130763312912814529.

## What is here

- `POSTS.json` — the four entry post addresses, all from
  @Borjigin_Mahgal, each quoting a different @makefunai pool post.
- `pool.md` — which pool post each entry post answers, and how the
  four were chosen.
- `main.ts` — the audit program (Node 22+, standard library only, no
  network). It reads `POSTS.json`, puts every address through a
  layered audit, and copies the audited bytes to the output directory.

The four pool posts were picked by exposure at selection time
(2026-12-15, views as read then): Shelf-Made Tycoon (72.8K),
WalletFeed (46.6K), Swipefast (43.4K) and the farming-game thread
addition under the Shelf post (39.2K). The only newer pool post since
the previous day's selection was a token-radar results post with far
less reach. Each answered pool post was already liked from the same
account (pink heart verified on screen before quoting), and the entry
posts stay up until any prize is paid.

## Run

```sh
node main.ts --selftest
MAKEFUN_BOT_DIR=. MAKEFUN_OUTPUT_DIR=out node main.ts
```

The audit refuses (non-zero exit, nothing written) on: non-UTF-8 or
control bytes, a duplicated or extra JSON key, anything but 1-4 bare
`https://x.com/<handle>/status/<id>` addresses, a placeholder or
@makefunai handle, mixed accounts, duplicate/descending/implausible
snowflake ids, ids spanning over 48 hours, or a non-canonical
serialization. Digests (SHA-256, FNV-1a 64, CRC-32) are computed twice
and re-checked against the written bytes.
