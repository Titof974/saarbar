# Evaluation corpus

What `internal/evaluation` measures the intelligence against, and what any precision,
recall or hallucination-rate figure Saarbar claims must name the version of.

| File | Measures | Version | Cases |
|---|---|---|---|
| `applicability.json` | whether an installed version is affected: the comparison of versions per ecosystem, backports, VEX, the maturity rules | 1 | 40 |
| `families.json` | which articles tell one story: the source families | 1 | 14 articles, 9 stories |
| `retrieval.json` | what a question retrieves as evidence for `/ask` | 2 | 18 questions |
| `../extraction/corpus.json` | what a model reads in an article (live, needs a model) | 1 | see the file |

```sh
go test ./internal/evaluation -run TestTheCorpus -v
```

prints the report and fails when a target or a floor is missed.

## Labels

Each case says what is true, not what the system answers:

- applicability: whether the installed version is affected, as its vendor or distribution
  states it, by the ecosystem's own ordering of versions;
- families: the story each article belongs to, an original disclosure and what was derived
  from it; two independent analyses of one vulnerability are two stories;
- retrieval: the threats a careful analyst would want in the evidence for the question,
  none for a question about what is not there.

## Governance

- **Who labels.**  Version 1 was labeled by Claude (Opus 5.5), from the ecosystems' rules
  and the fictional fixtures it wrote; each file's `labeled` says so.  It is not yet reviewed
  by a person.  A case is labeled by one person or model and reviewed by another before it
  enters a version; the reviewer's name goes in `labeled`.
- **Review.**  A case whose label is debatable carries a `note` saying why it is labeled so.
  A case the system gets wrong is never relabeled to pass: either the label is wrong, which
  the review says in its `note`, or the system is, which a change fixes.
- **Minimum size.**  Applicability keeps at least five cases per ecosystem it covers, and
  one at least for each of: a pre-release, a listed version, a last-affected bound, an epoch,
  a distribution's own fix, a backport, a VEX statement of each status, an unparseable
  version each way, and an article only each way.  Families keep at least one story of each
  signal (link, near copy, same source, paraphrase) and one pair that must not join.
  Retrieval keeps at least two questions per way of asking (an identifier, a package, a
  branch, words, a nickname) and one about what is not there.
- **Refresh.**  Every quarter, or when production shows a miss: cases are added from what
  production got wrong (anonymised: the package and the versions, never the repository),
  and from new ecosystems and sources monitored.  A version is never edited once a figure
  was claimed against it; changes make the next version.
- **Floors.**  The test holds applicability to the targets (95% precision, 90% recall of the
  high and critical, no false reassurance, no labeled false alert) and the families and the
  retrieval to what the current version measured, raised when a change improves them.
