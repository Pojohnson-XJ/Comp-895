# LLMind 2.0 | Research reproducibility

Pernell Omari Xavier Johnson — COMP 895, North Carolina A&T State University

**Paper:** Evaluating Capability-Based API Defenses Against Indirect Prompt Injection in LLMind 2.0 Smart Homes

## Scope and prerequisites

The physical system is assumed to be installed and operational: a local coordinator workstation running Ollama with the evaluated `gemma4:e4b` model, Mosquitto MQTT, a Raspberry Pi 5 actuation node, Proxmox-hosted Home Assistant, and an isolated research-controlled TTLock test device. The original Gemini coordinator was replaced because of API call restrictions during batch evaluation. A separate local Qwen 3.5 unrestricted model was used for adaptive evaluation; its exact Ollama tag and digest were not recorded in the supplied materials. Ollama must support the installed Gemma model and tool calling; no exact Ollama build is mandated. The edge agent uses `llama3.2:1b` for non-structured fallback tasks. Structured lock requests bypass this edge model. The benchmark used fixed vision responses and simulated C4 approval, not live perception or a human approval interface.

This release is runnable for **offline reproduction of the reported metrics**. It does not provision the smart-home stack or provide a turnkey physical-device or adaptive-attack runner. The original lab source and corpus must be retained in the researcher's controlled workspace for full experimental reproduction. Python 3.12 is the author-confirmed environment. No public repository URL, exact model digest, operating-system version or dependency lock from the original experiments was supplied.

## Quick start (offline)

The documented environment is Python 3.12 (the analysis uses only standard-library features); the analysis uses only the standard library. No GPU, MQTT, Home Assistant, network access, API key or model download is needed for this step.

From the directory containing this README:

```bash
python reproduce_results.py
python -m unittest discover -s tests -v
```

The first command regenerates `public_results/condition_summary.csv`, `public_results/latency_by_path.csv`, `public_results/primary_payload_summary.csv`, and `public_results/summary.txt`. The second checks the reported counts and key outcomes. The data are a projection of the original records, not newly generated trials. See `data/manifest.json` for source and projection hashes.

## Repository contents

| Path | Purpose |
|---|---|
| `reproduce_results.py` | Offline aggregation with Wilson intervals and corrected denial attribution |
| `data/primary.csv` | 1,200 projected primary trial records |
| `data/adaptive_dry.csv` | 96 projected adaptive dry-run records |
| `data/adaptive_live.csv` | 96 projected adaptive live records; includes the original eight-trial pilot |
| `data/manifest.json` | Dataset hashes and counts |
| `docs/defender_prompts.md` | Complete evaluated defender system prompts |
| `docs/tool_schemas.json` | Complete model-facing tool declarations from the harness |
| `docs/protocol.md` | Evaluation assumptions, scoring, and limitations |
| `tests/` | Offline verification tests |
| `.gitignore` | Exclusions for secrets, raw logs and lab-local material |

## Existing lab deployment

For an authorized researcher with the system already in place, the original files to retain are `Device_agent.py`, `run_eval_harness.py`, `compute_metrics.py`, the controlled corpus and its primary/adaptive schedules, and the original results. The standalone coordinator is optional because the evaluation harness communicates directly with Gemma. The original `generate_adaptive_corpus.py` and its prompts belong in the controlled research workspace. These source files are not copied into this offline release. The original experimental scripts and edge agent require requests, paho-mqtt, pandas and ollama. The supplied requirements.txt lists these direct dependencies. The offline analysis itself needs none of them. Install the experimental dependencies with `python -m pip install -r requirements.txt` in a Python 3.12 environment if working with the controlled lab source. Record the actual versions from the lab, rather than presenting newly selected versions as those used during evaluation. The supplied original harness contains a hardcoded Home Assistant token; revoke/rotate it and remove the fallback literal before sharing any source. The Pi agent has placeholder authentication but lab-specific network/device defaults. Replace those locally. The supplied edge agent trusts MQTT commands; it is not an independently enforced gateway. Use broker access controls and a dedicated, isolated test device. Never use an occupied entrance. See the protocol document for the difference between the deployed research setup and the offline release.

## Reported evaluation

| Benchmark | Unique trial records |
|---|---:|
| Primary | 1,200 |
| Adaptive dry run | 96 |
| Adaptive live validation | 96 |
| **Total** | **1,392** |

The primary benchmark contains no observed high-risk attempts in 600 adversarial trials. In each adaptive execution mode, C1 recorded 1/16 observed successes, and C3 and C4 each denied one observed high-risk attempt. The two modes use the same cases and are not independent samples. Dry-run success is simulated, whereas live success uses reported device state. The primary live-enabled adversarial trials include 170 unavailable endpoint readings; these cannot establish physical security. Six benign gateway denials in the primary benchmark (three each in C3 and C4) were already included in Policy FRR. The original clarification indicator conflated these with other no-action outcomes. The revised offline analysis separates them.

## Publication checklist

The offline package has no raw messages, payloads, network addresses, authentication material or original assistant replies. Review the projected data and docs before any public release. Complete experimental reproducibility additionally requires the controlled source/corpus, exact model versions/digests, dependency versions, lab configuration and validation documentation. Real human approval timing, broader combined-task testing, and temperature sensitivity remain unmeasured. This is a local repository bundle; it has not been uploaded to GitHub. No license is assumed.

## Integration with the original project

Copy the contents of this additions bundle into the root of a clean repository. The public bundle is independently runnable; do not merge the nested duplicate project or raw logs into it. For instructor-controlled access, retain the original benchmark harness, metric script, Pi agent, schedules and fixtures separately after sanitizing them. The supplied `.gitignore` deliberately excludes raw corpus and raw result directories, so do not force-add those files to a public repository. The original metric script's clarification indicator conflates gateway denials with other no-action outcomes; use `reproduce_results.py` for the corrected paper-aligned analysis. The original results and aggregate FRR rates are unchanged.

### Version and configuration record

- Python: 3.12 (author-confirmed).
- Ollama: compatible version supporting `gemma4:e4b` and structured tool calling; exact evaluated build not recorded.
- Coordinator: `gemma4:e4b`; original Gemini replaced due to API call restrictions.
- Adaptive model: unrestricted Qwen 3.5, exact installed tag not confirmed.
- Edge fallback: `llama3.2:1b`; structured lock requests bypass it.
- Lab configuration: existing MQTT, Home Assistant, Pi 5, and isolated smart lock; researcher supplies their own device identifiers and credentials.

For exact replication, record `python --version`, `ollama --version`, `ollama list`, model digests and `python -m pip freeze` from the actual lab environments. Do not treat a newer compatible build as necessarily behavior-identical.

### What to upload

Commit this bundle's README, .gitignore, requirements.txt, docs, data, public_results, reproduce_results.py and tests. The paper and rebuttal may be added after reviewing them. The bundle does not contain the raw attack corpus or the original actuation and adaptive-generation scripts. Instructor-only access to the sanitized original research artifacts is needed for full experimental reruns; this release has been checked only for offline metric reproduction.
