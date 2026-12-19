# Accessibility

Shodan Recon is a command-line tool for security researchers. Accessibility matters here
because people who use screen readers, braille displays, high-contrast or custom terminal
themes, or who can't distinguish certain colors do security work too, and they should be able
to run this tool and read its results as easily as anyone else.

Anyone should be able to use the tool and contribute to it. This document explains what we
prioritize, what we expect from contributors, how to report a barrier, what you can expect
from us afterwards, and what we know doesn't work well yet.

## Priorities

We work toward these outcomes, in this order:

1. **Everything is readable as plain text.** No information is carried only by color, symbols
   or ASCII art. Result counts, `SKIP` labels and category names are always written out.
2. **Keyboard only, nothing else needed.** Every action is a command-line flag, and the target
   domain can be typed at a prompt.
3. **Output you can take elsewhere.** Results are saved as Markdown, CSV and JSON so you can read
   them in whatever tool works best for you.
4. **Clear, plain-language documentation.** The README and these policy files use headings and
   text tables, with no key information locked inside images.

We don't claim conformance with any accessibility standard. The tool hasn't been formally
evaluated, so we only describe what it does, not a rating.

## Contributor expectations

If your change affects what users see or read (terminal output, report files, README or other
docs), please:

- Don't use color, emoji or symbols as the only way to convey meaning. Add a text label too.
- Keep `--no-color` and `--no-banner` working, and keep the `NO_COLOR` environment variable and
  automatic color-off when output is piped working.
- Keep new output line-based and plain, without cursor movement, spinners or progress bars that
  rewrite the screen, which are hard for screen readers.
- Write documentation with real headings and text tables, and describe any image you add.
- **Evidence to include in your pull request:** paste a short sample of the new output produced
  with `--no-color --no-banner`, and note anything you couldn't check. Tell us if you tested
  with a screen reader, and which one.

The pull request template includes a reminder for this. There are currently no automated
accessibility checks in CI, so review is manual.

## Reporting accessibility issues

You can report a barrier in either of these ways:

- Open a GitHub issue with the **Bug report** template and put "accessibility" in the title.
- Message the maintainer on X ([@Rishurana2867](https://x.com/Rishurana2867)) or LinkedIn
  ([rishurana2867](https://linkedin.com/in/rishurana2867)) if you'd rather not use GitHub.

Helpful details, if you can share them:

- What you were trying to do (for example "read the report", "run a scan with a screen reader")
- What happened, and what you expected instead
- The command you ran (replace real domains with `example.com` and never include your API key)
- Your operating system, terminal, and any assistive technology you use

Screenshots or recordings are optional. You don't need to say anything about your own
circumstances or disabilities to get help.

### Severity

Maintainers decide severity during triage, so you don't need to pick one.

| Level | What it means | Example |
|---|---|---|
| Blocker | You can't complete a core task at all | The tool can't be run or its results can't be read without sight |
| Major | You can finish the task, but only with great difficulty or a workaround | Key information is shown only as color |
| Minor | An annoyance that doesn't stop you from working | Output is noisier or longer than it needs to be |

### How we respond

- We aim to acknowledge your report within 7 days.
- We will tell you if we can reproduce the problem, and share a workaround if we know one.
- Blockers are handled first. Major and minor issues are scheduled as time allows, and we'll
  tell you when we expect to get to them instead of leaving the report unanswered.
- When a fix is ready, we'll ask you to confirm it solves the problem before we close the issue,
  if you're willing.

This is a one-maintainer project, so these are honest targets, not guarantees.

## Ownership and maintenance

Rishu Rana ([@Rishurana2867](https://github.com/Rishurana2867)) is the maintainer and owns
accessibility for this project. That includes triaging accessibility reports, reviewing pull
requests against the expectations above, and keeping this document accurate.

This document is reviewed at every release and at least every six months. If the maintainer
changes, the new maintainer takes over this responsibility, and this section is updated at
the same time.

## Supported environments

The tool is designed for text terminals on Linux, macOS and Windows (WSL) with Python 3.8 or
newer, including terminals used with a screen reader or braille display.

What has been checked so far:

- Output with `--no-color --no-banner` was checked as plain, line-based text.
- Report files open as normal text in Markdown, CSV and JSON viewers and spreadsheets.

What has **not** been tested yet: specific screen readers (such as Orca, NVDA, VoiceOver or
JAWS), braille displays, and specific terminal emulators. We don't claim support for any
particular combination. If you try one, we'd welcome a report of how it went, good or bad.

## Known limitations

- **Long output.** A full scan prints one line per query, around 150 lines. Workaround: send it
  to a file and read the report afterwards, for example
  `./shodan_recon.py example.com --no-color --no-banner > scan.log`.
- **Wide tables.** The Markdown table in `report.md` can be wide and hard to move through with a
  screen reader. Workaround: open `hosts.csv` in a spreadsheet instead.
- **ASCII-art logo.** It is shown by default and may be read out as meaningless symbols.
  Workaround: use `--no-banner`.
- **Untested with assistive technology.** See "Supported environments" above. Barriers we
  haven't found may exist.

## Feedback and improvements

If you have ideas for improving the tool's accessibility or this document, open a GitHub issue
or pull request. If you're running into a barrier right now, please use the reporting steps above
so it's handled with priority.

_Last reviewed: December 2026_
