# Oxozone

Ultra-fast `-O3`-class optimizing compiler backend written in Blood (`0.0.26`), targeting AArch64 macOS first and Blood's emitted LLVM IR subset as North Star #1.

## Docs & Skill
- Architecture & IR spec: `docs/spec.md`
- Blood language skill: `~/.blood/toolchains/v0.0.26/share/skill/SKILL.md` (read before writing `.blood` code)

## Workflow
- Ensure `~/.blood/bin` is on `PATH`.
- Inner loop: `blood test`
- Finish gate: `blood check && blood lint && blood build`
- Inspect Blood-emitted LLVM IR (our backend's target input): `blood build --emit ir -o /tmp/oxozone.ll`
