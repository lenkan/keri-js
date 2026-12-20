# Continue on the web

1. Open https://claude.ai/code and start a new session.
2. Choose the repository `lenkan/keri-js` and the branch `keri-api-plan`.
3. Paste this:

```
Read docs/plan/keri-api.md and the programs in docs/plan/keri-api/. They are the design for the
new API, and nothing in them is implemented yet. "Decided in review" has what we agreed on.

We were discussing the controller sketch (controller.ts and 8-controller.ts). When I have agreed
to it, the next step is step 3: pending key events in `keri`, with programs 1-4 as tests.

Keep text and code simple and short. Follow AGENTS.md. Work on a branch, and don't push to main
or publish without asking me.
```

To read first: `keri-api/8-controller.ts` shows how the controller is used, and `keri-api/controller.ts` is
the sketch of it.

## Good to know

- The new session does not have the earlier conversation, the global `CLAUDE.md` or the memory from the
  computer at home. What it needs is in `keri-api.md`.
- `npm run test:interop` needs Python with KERIpy, see the README. CI runs it on `main`.
- The plan in this folder is the one to change. The copy in `~/.opencode/plan/` is old.

## Back at the computer

Run `claude --teleport` in a checkout of the repository, and choose the session.
