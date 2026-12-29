---
name: second-look
description: Checks a finished program a second time, in another way than it was built and tested, and tests its security. Use when a program, site, game or tool has just been made or changed a good deal, when Mihenk's hook asks for it, or when the user asks for an audit, a security test or a second check.
---

# Second look

The first check asked "does it do what I built?". This one asks "what did I not think of?". Tests that already passed prove nothing here; do not run them again and call that a check.

## 1. Machine

Run `mihenk check <project>`; make a release build first if there is none. It builds a clean copy without network, looks for secrets, asks for known weaknesses of the packages, reads code and settings, inspects the built program and calls it with odd arguments. It can take minutes when the clean copy is built for the first time.

- A finding is a question. Read the place, then either fix it or say why it holds.
- NOT RUN and BROKEN lines cover nothing. Say so in the report.

## 2. As a stranger uses it

Go through the finished program itself, not its source, along another way than before:

| Kind | How |
| --- | --- |
| Site, web program | Start it on this computer, then `mihenk web http://localhost:PORT`. Then use it in a browser, or with Seyir (`game_start` with the address or the .html file) when there is no browser tool: empty, very long and wrong entries, back button, reload half-way, narrow window, keyboard only. Forms sent with POST are not covered by `mihenk web`; try `<b>x</b>` and `'` in them by hand. |
| Game | Play it with Seyir (`game_start`, `game_play`): the first minute as a new player, then against the rules: into walls, all keys at once, pause at bad moments, losing on purpose. |
| Program with a window | Start it with Seyir as well: every button once, then in an odd order. |
| Command line | A real task from beginning to end, following only the README. |

Only attack programs that run on this computer and belong to the user.

## 3. Fresh eyes

For a new program, or when a change touches sign-in, files, network or other people's data, start the agent `mihenk:denetci`. Give it the folder, how to start the program, and what the user asked for in the user's words. Do not tell it what you believe to be right or wrong. Skip it for small changes.

Look at each of its claims yourself before acting on it.

## 4. End

Fix what is real, add a test for each fixed fault, and run the check that found it again. Then tell the user, in their language and briefly:

- found and fixed
- found and left, with the reason
- not checked, with the reason

Never write "secure". Write what was tested.
