# Tahuya Labs detection rules

YARA and Suricata rules published with the notes and reports on [tahuyalabs.com](https://tahuyalabs.com/). Every file here is a byte-for-byte copy of a file already live on the site's [rules page](https://tahuyalabs.com/rules/). A rule is added here only after it is published there.

## What is here

- `yara/<family>/`: YARA rules, by malware family.
- `suricata/<family>/`: Suricata rules, by family.
- `INDEX.md`: one line per file, giving its family, what it covers, its rule count, the date it was first published, and a link to the family page on the site. Each family page links the notes behind its rules.
- `SHA256SUMS`: the SHA-256 of every rule file. These match the files served at tahuyalabs.com/rules/.
- `CHANGELOG.md`: what each update added, changed or removed, and the note or correction behind it.
- `CORRECTIONS.md`: every correction to a published rule: what was wrong, what changed, when, and the note it belongs to.

## Testing

The notes linked from each family page say where each rule came from and what it was tested against. This repository does not repeat that.

On every update, a check in this repository compiles each YARA file and loads each Suricata file. It shows that the rules parse. It does not show that they detect anything. Test the rules against your own files and traffic before you rely on them.

## How the rules are made

The [method page](https://tahuyalabs.com/method/) describes how the work is done. The analysis was AI-assisted.

## Reporting a problem

If a rule is wrong, misses what it should catch or matches what it should not, open an issue in this repository. Issues are read by people. No response time is promised.

Outside pull requests are not merged. A fix is made on the site first and then copied here, with a line in CHANGELOG.md and, for a correction, in CORRECTIONS.md.

## License

Everything in this repository, the rule files and the text files alike, is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), credit Tahuya Labs: the same terms as the note text on the site. See LICENSE.
