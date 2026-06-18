# OpenMythos+ Architecture

OpenMythos+ is a theoretical local-first reasoning and scanner architecture. It is designed around small local models, optional provider APIs, recursive refinement, evidence checks, and dynamic stopping instead of raw model size.

This is only a theoretical representation of how Clause Mythos might work.

The recurrent-depth stability changes are inspired by [Parcae: Scaling Laws For Stable Looped Language Models](https://arxiv.org/html/2604.12946) by Hayden Prairie, Zachary Novack, Taylor Berg-Kirkpatrick, and Daniel Y. Fu.

## Folder Layout

```text
openmythos+
|
+-- core/
|   +-- orchestrator.py
|   +-- reasoning_engine.py
|   +-- refinement_engine.py
|   +-- memory_engine.py
|   +-- planner.py
|   +-- verifier.py
|   +-- scorer.py
|
+-- providers/
|   +-- local_provider.py
|   +-- openai_provider.py
|   +-- anthropic_provider.py
|   +-- gemini_provider.py
|   +-- mistral_provider.py
|
+-- agents/
|   +-- researcher.py
|   +-- critic.py
|   +-- fact_checker.py
|   +-- synthesizer.py
|   +-- optimizer.py
|
+-- memory/
|   +-- short_term/
|   +-- long_term/
|   +-- vector_store/
|   +-- session_store/
|
+-- gui/
|   +-- settings/
|   +-- workflows/
|   +-- monitoring/
|   +-- chat/
|
+-- plugins/
+-- tools/
+-- workflows/
+-- logs/
+-- config/
```

## Better Than 100 Repeated Loops

Running the exact same prompt 100 times usually wastes compute. OpenMythos+ uses role-based iterative cognition, where each pass has a different job:

```text
Draft
down
Critique
down
Improve
down
Verify
down
Improve
down
Fact Check
down
Improve
down
Compress
down
Expand
down
Final
```

Each loop must either improve the result or stop. This keeps the system usable on low-end PCs.

## Multi-Pass Cognitive Pipeline

### Pass 1

Initial Answer

Generate the first response.

### Pass 2

Self-Critique

Find:

- contradictions
- weak reasoning
- unsupported claims
- hallucinations

### Pass 3

Correction

Fix all issues.

### Pass 4

Expansion

Add missing context.

### Pass 5

Alternative Perspectives

Generate:

- opposing views
- edge cases
- hidden assumptions

### Pass 6

Fact Verification

Check consistency against:

- local documents
- web
- memory

### Pass 7

Optimization

Remove:

- fluff
- repeated information
- low-confidence statements

### Pass 8

Final Synthesis

Merge everything.

## Recursive Reasoning Tree

Instead of one linear path:

```text
A -> B -> C
```

OpenMythos+ can build branches:

```text
Question
|
+-- Path A
|   +-- A1
|   +-- A2
|
+-- Path B
|   +-- B1
|   +-- B2
|
+-- Path C
    +-- C1
    +-- C2
```

Each branch gets scored, weak branches are discarded, and strong branches are merged.

## Dynamic Loop Count

Instead of fixed 100:

```text
while quality_improves:
    refine()
```

Stop when:

```text
improvement < 1%
```

Benefits:

- faster scans
- less GPU usage
- better output quality
- avoids repeating weak answers

## Expert Council Mode

Run multiple roles over the same evidence:

```text
Researcher
Critic
Engineer
Writer
Fact Checker
```

Then:

```text
debate
down
vote
down
merge
```

This helps a 7B model behave more like a larger model by forcing disagreement, evidence checks, and synthesis.

## Confidence Scoring

Every pass gets:

```text
reasoning_score = 0-100
fact_score = 0-100
consistency_score = 0-100
confidence_score = 0-100
overall_quality = weighted average
```

Low confidence branches are removed. High confidence branches feed the final synthesis.

## Reasoning Cache

If a similar scan or question was solved before:

```text
load previous reasoning
down
adapt
down
improve
```

This reduces compute and makes small local models feel stronger over repeated use.

## Provider Layer

The GUI supports:

- Local
- OpenAI
- Anthropic
- Gemini
- Mistral

Users can bring their own API key and choose the model for that provider. Local mode stays available for offline and low-end systems.

## Scan Strategies

- Fast: rules only
- Balanced: rules plus one synthesis
- Deep: multi-pass refinement
- Research: deeper verification and alternative perspectives
- Recursive: branches plus scoring and merge

## Scanner Release Checks

Before release, scan:

- infinite loops
- recursion failures
- memory leaks
- hallucination-prone prompts
- prompt injection risk
- token waste
- duplicate reasoning
- API key leaks
- path traversal
- arbitrary code execution

## Key Improvement

The main improvement over the base recurrent model is not repeating the same output. It is combining:

- recursive reasoning trees
- critic and verifier agents
- dynamic stopping
- confidence scoring
- reasoning cache
- provider abstraction
- local memory
- tool-augmented verification

That architecture can make a local 7B model perform closer to larger systems on complex scanning and analysis tasks without requiring high-end hardware.
