# Contributing

Thank you for helping. The most useful contribution is a tool call the guard gets wrong, or a set of cases written by someone who hasn't read the rules.

## Set up

You need Python 3.11 or later and nothing else.

```bash
python3 -m unittest      # the tests
python3 -m evals.run     # the evaluation
```

GitHub runs both on every pull request.

## Two kinds of cases

| File | What it is for | May a rule be changed to suit it? |
|---|---|---|
| `evals/data/dev.jsonl` | Building and fixing the rules | Yes |
| `evals/data/heldout.jsonl` | Measuring the guard | No. Changing a rule to pass one of these makes the score meaningless |

Label a case as [the labelling guide](evals/data/LABELLING.md) says. New held-out cases go in their own pull request, with no change to the guard.

## Make a change

1. For anything larger than a small fix, open an issue first.
2. Add a development case or a test that fails without your change.
3. If a result changes, update the README and `evals/results.txt` from a fresh run. A test fails if they disagree. Report a worse number too.
4. Sign off each commit with `git commit -s`, under the [Developer Certificate of Origin](https://developercertificate.org/). Anyone named as a co-author signs off too. A check looks for both.
5. Open a pull request and fill in the template.

## Project rules

- **Unknown means ask.** A command the guard can't read is never allowed quietly.
- **It only makes things stricter.** The guard never overrides Claude Code's own rules.
- **Commands are only read as text.** No test or case may run one.
- **No dependencies, network calls or model calls.**
- **No real secrets or private paths** in a case. Make them up.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Use of AI tools
You can use them. You are responsible for all of it, so understand, test and be able to explain every line you send.

- Write your commit messages, your pull request description and your comments yourself, in your own words. Don't let an AI agent write or post them for you.
- Never name an AI tool as an author, a co-author or the one who signed off.
