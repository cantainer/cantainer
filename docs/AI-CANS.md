# AI in a Can

**Status: proposed (maintainer, 2026-12-07). Nothing here is implemented yet.** This is the brief
for [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phase 13, which turns it into steps. The brief (the
second part of this file) is kept as the maintainer wrote it. The first part is a first reading
of how it meets the code as of 0.0.25. It's to be verified in step 13.1, not relied on.

## First reading against 0.0.25 (to verify in 13.1)

What already fits:

- **A model is a can.** A can is one program, its libraries, its files and a manifest, with a
  per-file content-addressed store and signed OCI distribution. A llama.cpp binary plus a GGUF
  file is the same shape. The binary is `cant build`'s `binary` preset or `cant pack`, and the
  weights are files in the can.
- **The security defaults are already the defaults.** No network unless declared. Files only
  where the manifest or the command line grants them. Protected paths (credentials, SSH keys)
  can't be granted by any manifest. The environment is an allow list. `CANT_REGISTRY_*` is never
  passed. Exec targets are declared.
- **The distribution is there.** It covers signatures checked against a trust policy
  (0.0.24), approval of the rights a can asks for (0.0.25), a pull on first use, and tags
  pinned locally, so later runs don't touch the network (0.0.25). `canx qwen3-0.6b "…"` already
  has the right shape: a short name in `ghcr.io/cantainer`.
- **Pipelines work as for any cant.** stdin, stdout and stderr pass through, the exit status is
  the program's, and `canx` writes only to stderr.

Gaps, as far as a first reading goes:

- **A Canfile has one `url` source** (plus a license file). There is no list of extra pinned
  resources, which is §5 of the brief.
- **Bundle compression.** A can's files ship in per-package bundles, compressed (gzip, or xz
  since format 4). Compressing a GGUF file of several hundred MB with xz costs build and pull
  time for almost no gain. A resource probably needs its own layer, stored uncompressed or with
  a fast codec. That one decision also makes weights reusable across cans and architectures
  (the brief's "independent OCI layers").
- **How installed files are laid out.** A model should be memory-mapped from the store, not
  copied. Whether installing a can copies or hard-links store files decides the disk use and
  the page-cache sharing (also relevant to `cant gc`, 0.0.26).
- **No resource limits.** There is no memory, CPU, thread or time governance today (brief §9).
- **No hardware capabilities.** No device access beyond the runtime's `/dev/null` etc. (brief §8).
- **The seccomp baseline and Landlock rules haven't been tried against a multithreaded
  inference engine**, for example its `/proc` and `/sys` CPU-feature probes and huge pages. A
  spike will show it.

## The brief (maintainer, 2026-12-07)

### 1. Strategic vision

Cantainer is evolving beyond secure, portable executable packaging toward a unified execution
and distribution layer for AI-native software.

The next major phase is **AI in a Can**.

An AI model should be distributable and executable just like any other Unix utility. Its model
weights, inference engine, dependencies, configuration, provenance and security permissions
should form a self-contained, versioned, verifiable executable artifact.

An AI model should not necessarily require:

- A dedicated inference daemon.
- Docker or a separate container engine.
- A Python environment.
- A centralized model management service.
- An external API.
- Unrestricted access to the host system.
- Manual installation of inference dependencies.

The ultimate vision is an ecosystem in which AI models, MCP servers, autonomous agents and
traditional CLI tools are all distributed as Cans and executed under a consistent security and
permission model.

**AI models should become composable, capability-constrained Unix primitives.**

### 2. Existing architecture

Before making changes, thoroughly analyze the current state of:

- https://github.com/cantainer/cantainer
- https://github.com/cantainer/cans

Review the actual implementation, documentation, specifications, recent releases, build
pipelines and security architecture.

Pay particular attention to:

- Canfile specification.
- Can building and publishing.
- OCI artifact structure.
- Artifact storage, caching and deduplication.
- Runtime isolation.
- Landlock and seccomp policies.
- Permission manifests.
- Native executable loading.
- Architecture-specific artifacts.
- Existing MCP server implementations.
- CLI and execution interfaces.
- Integrity verification, signing and provenance.

Do not assume that previously documented functionality accurately reflects the current
implementation.

Build on the existing architecture. Avoid introducing parallel mechanisms where existing ones
can be extended.

### 3. Target developer experience

The following examples illustrate the desired experience. Adapt the syntax to the actual
Cantainer CLI conventions.

General-purpose local inference:

```bash
canx qwen3-0.6b "Explain quantum entanglement"
```

AI as a Unix pipeline component:

```bash
cat document.txt | canx summarize
git diff | canx code-review
cat message.txt | canx translate-hebrew
```

Specialized AI capabilities:

```bash
canx whisper recording.wav
canx embed document.txt
canx ocr image.png
```

Interactive inference:

```bash
canx qwen3-0.6b --interactive
```

The initial download may require network connectivity, but subsequent execution should be
capable of operating entirely offline.

The inference process itself should not require network permissions.

Support conventional Unix behavior:

- Standard input.
- Standard output.
- Standard error.
- Streaming output where appropriate.
- Meaningful exit codes.
- Signal handling.
- Machine-readable output where appropriate.
- Composition with other CLI tools and Cans.

Do not introduce AI-specific CLI commands unless they are genuinely necessary.

### 4. Architectural principles

#### 4.1. An AI model is a Can

An AI Can may contain:

- A native inference executable.
- Model weights.
- Tokenizer and model configuration.
- Required runtime libraries.
- Prompt templates.
- An executable entry point.
- A permission manifest.
- SBOM and provenance information.
- Model and runtime licensing information.

An AI Can should remain a regular Can, not a separate artifact category or execution subsystem.

The Cantainer runtime should remain agnostic to whether it is executing a language model, an MCP
server, a compiler or a conventional Unix utility.

#### 4.2. Immutable and reproducible distribution

Model weights and inference engines must be pinned to immutable versions or content digests.

Where applicable, use:

- Cryptographic content verification.
- OCI content-addressed storage.
- Artifact signing.
- Build provenance.
- Model licensing metadata.
- Upstream model identification.
- Dependency SBOMs.

A published Can should identify the exact model and inference engine it contains.

Never silently download or replace model weights at execution time.

#### 4.3. Security by default

AI inference is a particularly valuable use case for Cantainer's security architecture.

By default, a local inference Can should have:

- No network access.
- No access to unrelated host files.
- No access to credentials.
- No access to SSH keys.
- No access to host environment secrets.
- No unnecessary writable filesystem access.
- No ability to invoke arbitrary host executables.

Explicitly authorized input files and output destinations should remain accessible according to
the existing permission model.

Treat model weights, inference engines and model-generated content as potentially untrusted.

Investigate the security implications of malicious model artifacts, parser vulnerabilities,
prompt injection and tool invocation.

Distinguish runtime isolation from AI behavioral safety. Sandboxing limits what a compromised or
manipulated process can access; it does not make model-generated content trustworthy.

#### 4.4. No mandatory daemon

Preserve Cantainer's executable-first architecture.

The default execution model should be:

1. Resolve the artifact.
2. Retrieve it if necessary.
3. Verify its integrity.
4. Establish the sandbox.
5. Execute the inference process.
6. Return the result.
7. Terminate.

Persistent inference sessions and model servers may be supported in the future, but they must
not become mandatory architectural dependencies.

#### 4.5. Native performance

AI workloads are computationally intensive.

Cantainer should introduce minimal overhead compared with executing the same inference engine
directly on the host.

Investigate:

- Memory-mapped model loading.
- Multithreaded inference.
- SIMD instruction support.
- CPU-specific optimizations.
- OS page caching.
- Model initialization overhead.
- Efficient artifact retrieval and extraction.
- Avoidance of redundant model copies.

Do not sacrifice security guarantees for performance without explicitly documenting the
trade-off.

### 5. Generic resource packaging

AI models expose a general requirement that extends beyond AI: executable packages frequently
require large, immutable external resources.

Examples include:

- Model weights.
- Dictionaries.
- Fonts.
- Geospatial datasets.
- Static databases.
- Language resources.
- Compiler toolchains.

Evaluate whether the existing Canfile specification already supports this sufficiently.

If not, design a generic mechanism for packaging additional immutable resources.

Illustrative syntax only:

```toml
[[build.resources]]
name = "model"
url = "https://example.org/model.gguf"
path = "models/model.gguf"
sha256 = "..."
```

Requirements:

- Multiple resources per Can.
- Mandatory integrity verification for remote immutable resources.
- Deterministic destination paths.
- Build-time retrieval.
- Build caching.
- Support for large files.
- Clear failure behavior.
- Backward compatibility.
- No AI-specific fields unless unavoidable.

Investigate whether model weights can occupy independent OCI layers, enabling weight reuse
across multiple inference engines, Can versions and target architectures.

Prefer compatibility with existing OCI tooling over proprietary artifact formats.

Evaluate CNCF ModelPack and Docker Model Runner for potential interoperability, but do not
introduce unnecessary dependencies on either.

### 6. First proof of concept

Implement the first AI Can in `cantainer/cans`.

Suggested initial configuration:

| Component | Selection |
|---|---|
| Model | Qwen3 0.6B |
| Model format | Quantized GGUF |
| Inference engine | llama.cpp |
| Execution | Native CPU inference |
| Architectures | Linux amd64 and arm64 |
| Network access | Denied during inference |
| Distribution | Existing Cantainer OCI infrastructure |
| License | Verify redistribution rights before publishing |

Select an appropriate quantization variant that balances download size, memory consumption and
inference quality.

Use pinned, verified upstream sources.

The first implementation must demonstrate:

- Building and publishing an AI Can using the existing infrastructure.
- Running local inference without Python or Docker.
- Running inference without network access.
- Passing prompts through arguments and standard input.
- Streaming generated output.
- Interactive inference, if supported cleanly.
- Enforcing filesystem permissions.
- Executing on supported architectures.
- Reusing locally cached artifacts.
- Correct signal and exit-code handling.

Do not modify the core runtime unnecessarily. Identify the minimum generic improvements needed
to make this implementation possible.

### 7. Expand beyond language models

The long-term objective is not to create another LLM runner.

Cantainer should become a general distribution and execution platform for AI capabilities.

Evaluate subsequent reference implementations:

| Can | Capability |
|---|---|
| whisper | Offline speech recognition |
| embed | Text embeddings |
| rerank | Semantic ranking |
| ocr | Optical character recognition |
| translate | Offline machine translation |
| summarize | Text summarization |
| code-review | Local code analysis |
| vision | Image understanding |
| tts | Text-to-speech |
| image-generation | Local image generation |

Prioritize small, specialized models that naturally behave like Unix utilities.

Each implementation should validate a different aspect of the generic Cantainer architecture
rather than introducing special-purpose runtime functionality.

### 8. GPU and hardware acceleration

Design for future hardware acceleration, but do not make GPU support a prerequisite for the
first release.

Investigate:

- NVIDIA CUDA.
- AMD ROCm.
- Vulkan.
- Intel acceleration.
- Linux GPU device access.
- Host driver compatibility.
- Device permissions.
- GPU-related ioctl restrictions.
- Hardware capability discovery.
- CPU fallback.

Consider a generic hardware capability model rather than an AI-specific GPU permission.

Illustrative syntax only:

```toml
[capabilities.hardware]
gpu = ["compute"]
```

GPU access must be explicitly authorized.

Never implement GPU acceleration by granting unrestricted access to host devices or disabling
sandbox protections.

Document limitations of GPU isolation and the security implications of sharing host drivers.

### 9. Resource governance

AI workloads introduce a need for more explicit resource management.

Evaluate generic runtime controls for:

- Maximum memory.
- CPU allocation.
- Thread limits.
- Execution time.
- Temporary storage.
- Process limits.
- GPU memory, where technically enforceable.

Investigate appropriate Linux mechanisms, including cgroups and resource limits.

These controls should benefit all Cans, not exclusively AI workloads.

Do not promise resource enforcement that the underlying operating system cannot reliably
provide.

### 10. Integration with the AI agent ecosystem

The broader architectural vision is:

```text
                   AI Agent
                       |
           +-----------+-----------+
           |           |           |
        AI Models   MCP Servers  CLI Tools
           |           |           |
          Cans        Cans        Cans
           |           |           |
     +-----------------------------------+
     |             Cantainer             |
     |                                   |
     | Distribution                      |
     | Integrity and provenance          |
     | Capability-based permissions      |
     | Execution and isolation           |
     | Resource governance               |
     +-----------------------------------+
     |            Linux Kernel           |
     +-----------------------------------+
```

An agent should be able to invoke a local model, communicate with an MCP server and execute
conventional tools through a consistent Cantainer security architecture.

Investigate how existing and future Cantainer capabilities could support:

- Permission delegation.
- Explicit data sharing between Cans.
- Agent-controlled tool execution.
- Local inference.
- Sandboxed RAG pipelines.
- Specialized AI model composition.
- Human authorization for sensitive capabilities.
- Auditable execution chains.

Do not allow model-generated instructions to implicitly authorize additional capabilities.

The model must not be able to grant itself permissions or bypass authorization boundaries.

### 11. Competitive positioning

Research and compare relevant existing technologies:

- Ollama.
- llama.cpp.
- Hugging Face.
- Docker Model Runner.
- CNCF ModelPack.
- LocalAI.
- BentoML.
- ONNX Runtime.
- Existing sandboxed AI execution systems.
- OCI-based model distribution mechanisms.

Identify opportunities for interoperability and reuse.

Cantainer should not attempt to compete primarily as an inference engine or model-serving
platform.

Its differentiation should be:

- Executable-level AI packaging.
- Native Linux execution.
- Unix composability.
- Explicit capability-based permissions.
- Kernel-enforced isolation.
- Immutable, verifiable distribution.
- No mandatory daemon.
- A unified ecosystem for AI models, MCP servers and traditional tools.

Avoid unsupported novelty claims. Clearly distinguish existing prior art from Cantainer's
proposed architectural contribution.

### 12. Implementation roadmap

Phase 1, architecture and feasibility:

- Analyze both repositories.
- Identify existing capabilities and gaps.
- Research relevant prior art.
- Evaluate security and performance implications.
- Produce an architecture decision record.
- Define measurable acceptance criteria.

Phase 2, the first AI Can:

- Implement a CPU-based Qwen Can.
- Reuse the existing build and publishing infrastructure.
- Implement only necessary generic packaging improvements.
- Add integration tests.
- Validate offline execution and sandbox enforcement.

Phase 3, the AI utility ecosystem:

- Add speech recognition.
- Add embedding generation.
- Add OCR or translation.
- Demonstrate Unix pipelines.
- Demonstrate integration with existing MCP Cans.

Phase 4, performance and scale:

- Optimize large artifact handling.
- Improve model layer reuse.
- Benchmark inference performance.
- Investigate persistent inference sessions.
- Introduce generic resource governance where justified.

Phase 5, hardware acceleration:

- Introduce explicit hardware capabilities.
- Add supported GPU backends.
- Establish a GPU security model.
- Validate host compatibility and CPU fallback.

Phase 6, the AI-native execution ecosystem:

- Demonstrate agents consuming AI, MCP and CLI Cans.
- Establish secure composition and permission delegation.
- Develop reference AI workflows.
- Position Cantainer as an execution infrastructure layer for AI-native software.

### 13. Testing and benchmarking

Compare native execution of the inference engine against execution through Cantainer using
identical models, parameters and hardware.

Measure:

- Cold-start latency.
- Warm-start latency.
- Time to first token.
- Tokens per second.
- Peak resident memory.
- Artifact download size.
- Extracted storage size.
- Cache reuse.
- Repeated invocation overhead.
- Sandbox initialization overhead.

Separate model-loading overhead from Cantainer-specific overhead.

Add security regression tests covering denied network access, unauthorized filesystem access,
environment leakage and privilege escalation boundaries.

Publish actual measured results, including unfavorable findings. Do not fabricate benchmarks.

### 14. Engineering constraints

- Preserve backward compatibility.
- Preserve Cantainer's core Unix philosophy.
- Keep the core runtime model-agnostic.
- Prefer Rust and native executables where appropriate.
- Reuse established inference engines.
- Avoid reinventing existing model formats.
- Avoid mandatory external services.
- Avoid introducing Python into the core runtime.
- Avoid unnecessary architectural complexity.
- Do not weaken existing security guarantees.
- Keep changes within the existing Cantainer repositories.
- Do not create a separate AI-specific repository or product.
- Do not expand the initial proof of concept into a full inference platform.

### 15. Expected deliverables

1. A technical assessment of the current repositories.
2. A prior-art and competitive landscape analysis.
3. A documented architectural proposal.
4. Architecture decision records for significant changes.
5. A prioritized implementation roadmap.
6. Required generic Canfile and build-system improvements, if any.
7. A working reference AI Can.
8. Automated tests.
9. Security validation.
10. Reproducible performance benchmarks.
11. CI/CD integration.
12. Updated documentation and README examples.
13. A compelling end-to-end demonstration.
14. A documented list of limitations, risks and future improvements.

Begin with repository analysis and architectural assessment, then proceed with the smallest
viable implementation.

Make incremental, reviewable changes. Clearly document assumptions and distinguish implemented
functionality from proposed future functionality.

### Final vision

**Cantainer: secure, composable execution infrastructure for AI-native software.**

A world where AI models are executable artifacts, intelligence is composable through Unix
pipelines, and every AI capability operates within explicit, verifiable security boundaries.

**Everything is a Can. Intelligence is no exception.**
