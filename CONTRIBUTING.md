# Contributing to Oxozone

We welcome research ideas, counterexamples and reproducible bug reports. Maintainers and their agents handle implementation, testing and integration. We generally close unsolicited code pull requests. **An issue is enough**, even if you have never built the compiler.

## Where to start

1. Read the [current experiment](notes/README.md#current-work) and search the [roadmap](notes/idea-bank.md) and [open and closed issues](https://github.com/int3/oxozone/issues?q=is%3Aissue). Search by mechanism and symptom. Prior attempts include failures.
2. [Open an idea](https://github.com/int3/oxozone/issues/new?template=idea.md), or add evidence to a related issue. Tell us what you noticed, why it matters and how we could tell whether your explanation is right. A paper, a tiny IR example, a counterexample, or a [representative workload](notes/benchmark-corpus.md) can be enough. Include a related ID if you found one.
3. For a [bug report](https://github.com/int3/oxozone/issues/new), give the revision, platform, minimal shareable input, command, expected result and observed result. Remove secrets and private data.

For example, “align hot loops” overlaps [BE-03](notes/idea-bank.md#be-03). “The effect depends on the target of the taken backedge, and here is an experiment that varies it independently” adds a testable distinction. Evidence that disproves our explanation is useful too.

The headline comparison gives both compilers identical LLVM IR. We welcome frontend proposals in the [Blood co-design backlog](notes/future-work.md). Please use development workloads only for optimization evidence. Leave the [holdouts](notes/benchmark-corpus.md#current-suites) untouched.

## What happens to an idea

We compare the specific mechanism, assumptions and test with dated issues and the roadmap as it stood when you submitted it. We record a new idea with a stable ID, source and attribution. For an overlap we point to the earlier entry and record any new evidence or independently useful variation there. A broad topic already on the roadmap does not preclude credit for a concrete advance. We can consider ideas outside the roadmap at any review.

When an idea changes what ships, catches a correctness issue or rules out a costly direction, we link the issue, result and contributor in [Credits](CREDITS.md). Tell us your preferred public name or handle, or request no public attribution. We credit distinct contributions separately. Submission carries no promise of implementation or schedule.
