---
name: architecture-review
description: Evaluate architectural alternatives alongside profile-driven fixes at each Oxozone rung checkpoint. Use when reviewing a completed rung and recommending the next one. Excludes implementation work and individual diff audits.
---

# Oxozone architecture review

Use the existing end-of-rung discussion. Start from the checkpoint's macro profiles, side-by-side disassembly, clean compile wall and latest rung report. Follow [AGENTS.md](../../../AGENTS.md) for measurement, compute locks and holdout discipline.

Form an initial view independently before debating the proposed bets. Identify the most consequential measured cost and the best local fix. Ask all five questions about the assumptions behind that fix. Consider alternatives outside the [idea bank](../../../notes/idea-bank.md), then check the bank for related experiments and negative results.

## Five questions

1. **Elimination.** What work could the compiler avoid entirely? If a pass is expensive, check why it runs, what it changes and which later passes depend on its results.
2. **Selectivity.** What previously rejected optimization becomes affordable on a small subset of functions, call sites or live ranges? Identify a cheap predictor of benefit and count the cost of finding candidates.
3. **Representation.** What information do we repeatedly reconstruct that we could preserve or express directly? Identify who owns the fact, what invalidates it and how to check it independently.
4. **Boundaries.** What changes if a decision moves across a pass, function, module, linker or language boundary? Account for information gained, lost parallelism and new correctness obligations. Keep Blood co-design proposals in [future-work.md](../../../notes/future-work.md) while comparing compilers on identical IR.
5. **Specialization.** Which costs come from supporting requirements Oxozone does not have? State the target, ABI or closed-world guarantee that permits a simpler design and what happens when it is absent.

## Fair comparison with LLVM

Apply this standard to optimizations proposed for the headline comparison on identical LLVM IR.

- **Correctness.** Justify the transformation using LLVM IR semantics, the target architecture or a documented ABI guarantee. Prove any closed-world assumptions from the linked inputs and link mode.
- **Language independence.** The same rule should fire on equivalent IR from another frontend. Check whether renaming ordinary user symbols would change the decision. A Blood runtime name alone cannot establish an optimization fact.
- **Equal information.** Use only input facts available to Clang in the comparison. Record ideas requiring extra BIR knowledge or private runtime promises in [future-work.md](../../../notes/future-work.md) for separate evaluation.

Blood can suggest a general optimization. For example, folding equality tests into a switch qualifies when the comparisons and control flow prove the rewrite. Inferring a callee's effects from a Blood naming convention fails the standard.

## Decide what is worth testing

Distinguish a failed implementation from the underlying idea. For example, Rung 13 reverted permanent call-save slots with selective splitting. Reopen splitting only with evidence for a different opportunity, such as frequent reloads on a call-free path with one localized conflict.

Researcher can use a focused literature or source check during the review to challenge a shared assumption. If evidence is missing, name the cheapest discriminating measurement and explain which decision it would change.

Compare the strongest alternatives with the local fix on expected runtime benefit, clean compile cost, generalization and verification risk. Separate static counts from executed costs and measured results from hypotheses. For a promising experiment, give the control, the correctness check and a result that would end the experiment.

## Hand off decisions to the repository

After forming an independent view, compare the live report’s opening forecasts with outcomes. Check the [roadmap](../../../notes/idea-bank.md) for duplicates, failures and missing experiments. Include relevant IDs, the contribution or source, evidence worth keeping, and any new condition that would justify a retry. Flag decisions or commitments that exist only in chat or temporary files. Preserve the distinction between a proposed experiment and one selected for implementation.

Neon reconciles this handoff in the existing checkpoint and opens the next [living report](rung-template.md) before implementation, following [AGENTS.md](../../../AGENTS.md). Advisors can propose additions in their brief without editing the same files concurrently.

Return a short, self-contained recommendation. Report only questions that changed the decision or exposed a useful test. A local fix can win. End the review at handoff to the next rung.
