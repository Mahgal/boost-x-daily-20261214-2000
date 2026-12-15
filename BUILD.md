# Build notes

- Four quote posts made 2026-12-15 09:17-09:21 CST from
  @Borjigin_Mahgal on the laptop seat (flock single-task lock, VNC via
  main-1 forward after the A1 forward refused the key); each pool post
  verified already liked (pink heart) from the same account before
  quoting. Pool re-listed at opening: the only newer pool post was a
  token-radar results post (22 likes), so the four highest-exposure
  pool posts carried over.
- Drafts checked against the previous five days' twenty entry posts
  (FxTwitter texts): no exact wording repeat, pairwise distinct.
- FxTwitter public readback x4 on 2026-12-15 01:24 UTC: author,
  quoted pool id >= floor, bounty link + @makefunai + play code
  present, timestamps inside the window, public.
- `main.ts` written file-by-file this session; one revision round
  after the first check (opening-time snowflake layer: entry ids must
  decode at/after 2026-12-14T20:00:00Z, plus its selftest case).
- Verify: `node main.ts --selftest` (23 cases + 4 digest fixtures ok);
  two runs into separate output dirs byte-identical and equal to
  POSTS.json (248 bytes, sha256
  e40267605d59d5a5ec10e0b33177552c43cdf2a13b3107e330a4316e29aef646).
