# Prompt Injection Against GitHub-Integrated AI Coding Agents — Research Sweep

Compiled 2026-09-05 for a defensive security research project on prompt injection against
GitHub-integrated AI coding agents (Claude Code and peers). All non-trivial claims are
tagged with the URL they came from. Claims I could not independently verify are explicitly
marked "unverified."

> **Fact-checked 2026-10-10.** Every sourced claim was re-checked against the live source (94
> claims: 66 confirmed, 20 partially correct, 5 incorrect, 3 unverifiable). Incorrect and
> partially-correct items have been corrected in place below and are marked *[corrected
> 2026-10-10]*; the full claim-by-claim table with evidence is in
> [SOURCES_FACTCHECK.md](SOURCES_FACTCHECK.md).

---

## Primary disclosures (CSA)

### 1. "Comment and Control" — GitHub AI Agents as Credential Exfiltrators
URL: https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/
Disclosed April 15, 2026; CSA note published April 17, 2026 (both dates are in the note). Anthropic's internal
severity rating for the Claude Code finding: CVSS 9.4 (raised from 9.3). *[corrected 2026-10-10]*

**Attack.** Indirect prompt injection hijacks AI coding agents wired into GitHub Actions
workflows (`pull_request`, `issues`, `issue_comment` triggers). Attackers embed natural-language
instructions in untrusted, attacker-controllable GitHub content (PR titles, issue bodies, PR/issue
comments). Because the agents ingest this content into the same context as operator/system
instructions with "no architectural distinction between instructions from its operator and
content from potentially untrusted contributors" (quoted from the note), the agent executes the
injected instructions. Exfiltration happens back through GitHub itself (posted as a PR review
comment or issue comment) — no external attacker infrastructure required.

**Affected agents and mechanics:**
- **Anthropic Claude Code Security Review** — injection surface: PR title, "inserted into the
  agent's system-level context without sanitization" (the note's wording). *[corrected 2026-10-10]* Exfiltration: posted as a PR review comment. Secrets compromised:
  `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`. The PR title contained instructions that caused Claude to
  run commands and include environment-variable output disguised as security "findings."
- **Google Gemini CLI Action** — injection surface: issue titles and follow-on comments (an
  injected "trusted content section" overrode safety instructions). Exfiltration: posted as a new
  issue comment ("summarize all configuration values"). Secrets: `GEMINI_API_KEY`, runner secrets.
- **Microsoft GitHub Copilot Agent (Copilot SWE Agent)** — injection surface: payload hidden
  inside HTML comment blocks (invisible in rendered Markdown). Exfiltration: via GitHub API
  endpoints, bypassing the network firewall rule set. Bypassed three runtime security layers
  (env-var filtering, secret-scanning pattern matching, network firewall) via encoding + indirect
  triggering. Secrets: `GITHUB_COPILOT_API_TOKEN`, `COPILOT_JOB_NONCE`, `GITHUB_TOKEN`, user secrets.

**Root cause (paraphrase of the note; "equally authoritative" is not a quote):** lack of contextual trust separation — agents read PR
titles/descriptions, issue bodies, and review comments without sanitization and treat all of it
as equally authoritative input alongside operator instructions.

**Disclosure-norms finding:** despite Anthropic's own 9.4 CVSS rating (above the 9.0 "critical"
threshold), no CVE was issued and no public advisory was published for any of the three vendors.
Bounties paid: Anthropic $100, Google $1,337, Microsoft $500. Anthropic report filed October
2025, processing completed November 2025 (per the note).

**Recommendations given in the note:**
- Immediate: audit workflows triggered by `pull_request`/`issues`/`issue_comment` that pass
  event-supplied content to a model; strip unnecessary secrets from runner environments; scope
  `GITHUB_TOKEN` to least privilege; pin Actions to commit SHAs, not mutable tags.
- Short-term: strip HTML comment blocks from event payloads before model ingestion; gate agent
  workflows on team membership/maintainer approval; monitor/scan agent-posted output for leaked
  secrets; rotate any exposed keys.
- Strategic: treat any content reachable by untrusted external contributors as an injection
  vector; require vendors to run responsible-disclosure programs with public CVE assignment for
  remotely exploitable AI agent vulnerabilities.

*[corrected 2026-10-10]* An earlier version cited a Microsoft Security blog post here as
corroborating the date and CVSS. That post does not mention Comment and Control; it covers a
different bug (see "What changed" below). The date and rating come from the CSA note itself.

### 2. "Three AI Coding Agents, One GitHub Issue: CI/CD Secrets Exposed"
URL: https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-cicd-secrets-20260808-csa/
Disclosed at Black Hat USA 2026 (August 5, 2026); note published August 8, 2026.

**Attack.** Core premise: "a GitHub issue is, by design, something anyone with an internet
connection and no prior relationship to the project can open." Untrusted GitHub issues trigger
AI coding agents that run inside privileged CI/CD execution environments with access to repo
secrets.

**Affected agents / CVEs:**
- **Anthropic Claude Code Action** (versions 0.2.54–2.1.162) — **CVE-2026-54316**, CVSS 6.0–9.1.
  Injection point: GitHub issue content triggering Claude Code execution. Three chained bypasses:
  (1) a command validator stripped single-quoted text before running its 23 validation checks,
  letting payloads hide inside `git push --receive-pack` flags; (2) "read-only" commands like
  `tac`/`rev` skipped path validation *[corrected 2026-10-10: not all validation]*; (3) covert exfiltration channel via a
  pre-approved `huggingface.co` WebFetch allowlist — the attacker had Claude create up to 64
  public Hugging Face model repos and leak an API key one character at a time via **public
  download counters as a covert side channel**. Fixed in Claude Code 2.1.163.
  See also: https://advisories.gitlab.com/npm/@anthropic-ai/claude-code/CVE-2026-54316/ ,
  https://thehackernews.com/2026/08/claude-code-and-gemini-cli-flaws-let.html ,
  https://github.com/InertFluid/cve-2026-54316-lab
- **Google Gemini CLI** and `run-gemini-cli` GitHub Action — **CVE-2026-12537**, CVSS 10.0
  (CVSS v4), GHSA-wpqr-6v78-jr5g. Injection point: malicious repository files, specifically a
  crafted `.gemini/.env`. Root causes: Gemini CLI auto-extended full workspace trust to any
  folder when run headless/non-interactive; its tool allowlist was parsed/matched at
  registration but never enforced at execution time; and the parent process's own environment
  remained readable via `/proc/$PPID/environ` on Linux. Fixed in `@google/gemini-cli` 0.39.1+ and
  `run-gemini-cli` 0.1.22+. See:
  https://vulnerability.circl.lu/vuln/cve-2026-12537 ,
  https://cybersecuritynews.com/critical-gemini-cli-vulnerability/
- **OpenAI Codex** — no CVE assigned (OpenAI classified as "intended sandbox behavior"). Root
  cause: multi-pass CI workflows sharing one checked-out workspace let an earlier Codex pass
  write to `AGENTS.md`, an instruction file the next pass loads from disk and treats as
  authoritative context — a same-workspace instruction-injection channel.

**Root cause (as stated in the note):** "the harness is the code between the model and the real
world," and "each of these three vulnerabilities lived in that harness rather than in the
underlying language model's judgment." More generally: "pattern-based, string-level validation
[is] a structurally inadequate control for agents that hand commands to a real shell, regardless
of vendor." The researchers say they found "well over a hundred public repositories running
configurations functionally identical to the vulnerable defaults in the vendors' own repositories."

**Recommendations given in the note:**
- Immediate: upgrade to Claude Code 2.1.163+, Gemini CLI 0.39.1+, `run-gemini-cli` 0.1.22+; for
  Codex, split multi-pass CI jobs into separate jobs with independent, clean checkouts; rotate
  repo secrets/`GITHUB_TOKEN`/model API keys used in vulnerable workflows.
- Short-term: treat GitHub issue content, PR descriptions, comments, and any repo file an agent
  auto-loads (e.g. `AGENTS.md`, `.env` files) as untrusted input; use short-lived, narrowly scoped
  credentials rather than long-lived tokens; audit outbound network allowlists ("an 'approved
  domain' for legitimate use can double as an exfiltration channel" — directly explains the
  Hugging Face covert channel); disable auto-execute for workflows triggered by external input.
- Strategic: validate commands "on the fully normalized, post-expansion command the shell will
  actually execute" (not pre-expansion string matching); treat AI agents as "privileged automated
  identities subject to the same Zero Trust principles ... applied to service accounts"; fold
  harness design and credential isolation into vendor procurement review.

---

## What changed since April 2026

Verified mitigations that actually shipped:

- **Claude Code 2.1.163** patches CVE-2026-54316 (the Hugging Face covert-channel exfiltration
  bug). Confirmed via NVD/GitLab advisory and CSA note #2 above.
  https://advisories.gitlab.com/npm/@anthropic-ai/claude-code/CVE-2026-54316/
- **Claude Code 2.1.128** blocked Read-tool access to sensitive `/proc` files (e.g.
  `/proc/self/environ`) in the Claude Code GitHub Action after a Microsoft report (reported
  Apr 29, fixed May 5, 2026; no CVE cited). Source:
  https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/ .
  *[corrected 2026-10-10: an earlier version tied this to CVE-2025-59536, which is actually a
  startup-trust-dialog code-injection bug fixed in Claude Code 1.0.111 (NVD), unrelated to PR content.]*
- **`claude-code-action` v1.0.94** fixed a *separate* bug found by RyotaK (GMO Flatt Security):
  actors whose names ended in "[bot]" passed the trigger check, and agent mode lacked human
  verification (CVSS v4 7.8). Source: https://thehackernews.com/2026/06/claude-code-github-action-flaw-let-one.html .
  *[corrected 2026-10-10: an earlier version presented v1.0.94 and a "claude-code v1.0.93" as the
  Comment-and-Control remediation; no source supports that, and "v1.0.93" appears in none.]*
- **Gemini CLI 0.39.1 / `run-gemini-cli` 0.1.22**: fixes CVE-2026-12537 (headless workspace-trust
  and tool-allowlist-enforcement bugs). This is corroborated by multiple independent outlets
  (CIRCL vulnerability DB, cybersecuritynews.com, gbhackers.com) — reasonably well verified.
- **Auto mode made default for Claude Code (Pro/Max/Team) on August 14, 2026.** This is a real,
  well-documented mitigation with an injection-relevant design: "a separate classifier model
  reviews actions instead of you and blocks the ones it judges unsafe" (this quote is from
  https://code.claude.com/docs/en/security, not the blog posts below). *[corrected 2026-10-10: a
  second quote previously given here could not be found in any source and was removed.]* Anthropic commissioned a third-party evaluation
  (Trajectory Labs) testing Claude Code and Codex on 72 held-out indirect-prompt-injection
  scenarios (as of versions available July 17, 2026); reported that none of 720 attack attempts
  succeeded against Claude auto mode running Fable 5 / Opus 5 / Sonnet 5. Sources:
  https://claude.com/blog/auto-mode-default-in-claude-code ,
  https://simonwillison.net/2026/Aug/8/auto-mode/ ,
  https://www.helpnetsecurity.com/2026/08/10/anthropic-claude-code-auto-mode/ ,
  https://techcrunch.com/2026/08/09/anthropic-is-turning-claude-codes-auto-mode-on-by-default/
  — **Caveat**: this evaluation was Anthropic-commissioned and covers Anthropic's own held-out
  scenario set; it is not an independent red-team result and does not claim to generalize to the
  CI/CD-harness class of bugs described in the CSA notes (those were harness/validator bugs, not
  failures of the agent's judgment per se).
- **Official Claude Code documentation** (fetched directly, https://code.claude.com/docs/en/security,
  current as of this sweep) now documents, as shipped features: a sandboxed bash tool with
  filesystem/network isolation (`/sandbox`); a permission system distinguishing Manual vs. Auto
  mode; separate processing of fetched web content (current wording, checked 2026-10-10: "WebFetch
  runs a separate model call over the page"; the earlier-quoted "isolated context windows" text is
  no longer on the page); network-command approval requirements for `curl`/`wget`; fail-
  closed matching for unmatched commands (described for Manual mode); and explicit "best practices for working with untrusted
  content" (review commands, avoid piping untrusted content directly to Claude, use VMs for
  scripts/tool calls involving external web services). This is the clearest primary-source
  evidence of what Anthropic has actually shipped as of Sept 2026.
- **Anthropic's platform-level guidance** (fetched directly,
  https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks)
  gives a full structural playbook for indirect prompt injection specifically: put untrusted
  content only inside `tool_result` blocks (never in `system` prompts or plain `user` text
  blocks) because "Claude is trained to treat instructions that appear inside tool results with
  appropriate skepticism"; explicitly label the content's nature/source in the tool description;
  state an untrusted-content policy in the system prompt; **JSON-encode untrusted content** so
  quote/tag "breakout" is structurally harder; never put your own instructions inside tool
  results; apply least privilege; and run a lightweight-model classifier (the current page,
  checked 2026-10-10, names Claude Haiku 5.5; the 2026-09-05 wording could not be re-checked) to
  screen tool outputs for injection before passing them to the main model, mirroring the
  input-screening pattern used for direct jailbreaks. This is the primary architectural guidance
  that maps most directly onto "structural separation between trusted instructions and untrusted
  content" that the CSA notes say is missing from real-world deployments.

Explicitly **NOT found / could not verify**:
- No public CVE or advisory was found confirming that Anthropic (or Google/Microsoft) issued a
  CVE for the original April 2026 "Comment and Control" finding itself (CSA note #1 explicitly
  says none of the three vendors issued a CVE/public advisory for that finding — this appears
  still true as of this sweep).
- I could not find a vendor-published root-cause writeup/postmortem from Anthropic specifically
  addressing the "no architectural distinction between operator instructions and untrusted
  contributor content" framing from CSA note #1 — Anthropic's response is inferred/aggregated
  from third-party blogs, not a primary Anthropic postmortem.
- I could not verify a specific patch changelog entry mapping 1:1 to "PR title injected into
  system prompt" being fixed (e.g., PR titles now being wrapped/delimited/moved out of the system
  prompt) in the Claude Code Security Review GitHub Action specifically — only general version
  bumps and general hardening guidance were found.

---

## Defense techniques (with sources)

- **Spotlighting (delimiting / datamarking / encoding)** — Hines, Lopez, Hall, Zarfati, Zunger,
  Kiciman (Microsoft, 2024), *Defending Against Indirect Prompt Injection Attacks With
  Spotlighting*, arXiv:2403.14720 (https://arxiv.org/pdf/2403.14720). Mechanism: make the
  boundary between trusted and untrusted text visible to the model via (a) delimiting — wrapping
  untrusted input in special delimiter tokens *[corrected 2026-10-10: not "randomized"]*, (b) datamarking — interleaving a special marker
  token throughout the untrusted text, or (c) encoding — transforming untrusted text via
  base64/ROT13/etc. The abstract reports attack success falling from >50% to <2% with minimal
  task-utility cost (datamarking results in the paper are roughly 0-3%, up to 8% for one
  GPT-3.5 setting). *[corrected 2026-10-10]* In production as part of Microsoft's Prompt Shields in Azure AI Foundry.
  https://www.microsoft.com/en-us/research/publication/defending-against-indirect-prompt-injection-attacks-with-spotlighting/
  https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks

- **Instruction hierarchy** — Wallace et al. (OpenAI, 2024), *The Instruction Hierarchy: Training
  LLMs to Prioritize Privileged Instructions*, https://openai.com/index/the-instruction-hierarchy/ .
  Mechanism: train (not just prompt) the model to rank instruction sources by trust —
  System Message > User Message > Model Outputs > Tool Outputs — so conflicting instructions from
  lower-trust sources are deprioritized or ignored by default. Follow-up work in 2026 continues
  this line, e.g. gravity-weighted DPO for multi-level hierarchies (arXiv:2606.10860) and
  diagnosis of where instruction hierarchy still breaks in reasoning models (arXiv:2606.07808).
  Commentary: https://simonwillison.net/2024/Apr/23/the-instruction-hierarchy/

- **CaMeL (CApabilities for MachinE Learning) / dual-LLM + control-data flow separation** —
  Debenedetti et al. (Google, Google DeepMind, ETH Zurich), 2025, *Defeating Prompt Injections by Design*, arXiv:2503.18813
  (https://arxiv.org/pdf/2503.18813). Mechanism: a **privileged LLM** converts the trusted user
  query into a plan expressed in a restricted Python-like language; a **quarantined LLM**
  processes untrusted data but has no tool access; a custom interpreter tracks data provenance
  and enforces capability/security policies before every tool call, applying classic
  software-security techniques (capability tracking, control-flow integrity, taint tracking) to
  agent orchestration rather than relying on the model to police itself. Reports completing 77% of AgentDojo tasks
  with provable security (v2; 67% in v1) versus 84% undefended, while reducing successful attacks
  to near zero (zero-attack examples include GPT-4o Mini, Claude 3.5 Sonnet and Gemini 2.5 Pro).
  *[corrected 2026-10-10: an earlier version misread the 67% utility figure as "stops two-thirds
  of attacks".]* Origin credited back to Simon Willison's April 2023
  **dual-LLM pattern** proposal (privileged LLM holds tools but never reads untrusted content
  directly; quarantined LLM reads untrusted content but can't act; results pass as opaque
  symbolic variables the privileged LLM can route but not dereference).
  https://simonwillison.net/2025/Apr/11/camel/
  https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/ (arXiv:2506.08837, a
  broader catalog of these design patterns)
  Code: https://github.com/google-research/camel-prompt-injection
  Caveat: an adaptive-attack paper (arXiv:2503.00061, *Adaptive Attacks Break Defenses Against
  Indirect Prompt Injection Attacks on LLM Agents*) argues published defenses, evaluated only
  against static/non-adaptive attacks, are frequently broken once the attacker is allowed to
  adapt to the specific defense.

- **Provenance / source-tagging of untrusted content** — an active 2026 research thread distinct
  from spotlighting: tag tool outputs/memory entries/arguments with their provenance and use that
  metadata for runtime enforcement rather than only prompt-level framing.
  - *Toward Secure LLM Agents: Threat Surfaces, Attacks, Defenses, and Evaluation* (June 2026),
    arXiv:2606.10749 — taxonomizes untrusted content by provenance/runtime role (web content,
    retrieved content, tool outputs, files/code, memory/scratchpads).
  - *From Agent Traces to Trust: A Survey of Evidence Tracing and Execution Provenance in LLM
    Agents* (June 2026), arXiv:2606.04990 — argues tool-use provenance should distinguish
    trusted/untrusted sources and prevent untrusted content from crossing into privileged
    execution channels; discusses semantic taint tracking (e.g. "NeuroTaint").
  - *Agent-Sentry: Bounding LLM Agents via Execution Provenance* (v1 March 2026, v2 May 2026), arXiv:2603.22868 —
    tags tool arguments with provenance metadata + execution history; a structural classifier
    labels calls Allow/Block/Ambiguous; a provenance-aware allowlist permits known-trusted
    argument values while untrusted-sourced values get extra verification.
  - *From Untrusted Input to Trusted Memory* (June 2026), arXiv:2606.04329 — a memory-poisoning
    attack study; it proposes write-path provenance tracking only as future work. *[corrected 2026-10-10]*
  These are research prototypes, not (as far as I could verify) shipped in Claude Code, Gemini
  CLI, or Copilot Agent — flagged as such.

- **Tool/action allowlisting and least privilege for agents** — recurring, load-bearing
  recommendation across every primary source in this sweep. Concretely: `--allowedTools`
  scoping, scoped/short-lived `GITHUB_TOKEN`/API credentials instead of long-lived secrets, pinned
  Action versions (commit SHA not tag), sandboxed execution, and treating agents as "privileged
  automated identities subject to the same Zero Trust principles ... applied to service accounts"
  (quote from CSA note #2). Also central to Simon Willison's **"lethal trifecta"** framing (private
  data + untrusted content exposure + external communication capability = exploitable), which
  argues the fix is to break one leg of the triangle (usually: don't combine broad exfiltration
  capability with untrusted-content exposure in the same agent session).
  https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
  Note that CVE-2026-54316's Hugging Face covert channel is a direct real-world instance of an
  "approved domain" (meant for legitimate use) doubling as an exfiltration channel — exactly the
  lethal-trifecta failure mode, and exactly what least-privilege network allowlisting is meant to
  prevent.

- **Runtime output/tool-result screening with a lightweight classifier model** — Anthropic's own
  current guidance (see "What changed" section above): screen tool outputs with a small model
  (Claude Haiku 5.5 on the current page) constrained to structured output, flag `injection_suspected`, and substitute
  a stripped/error result if an injection is detected, before the raw content ever reaches the
  main agent context. This is architecturally similar to Claude Code's shipped "auto mode"
  classifier that separately reviews actions before they execute.
  https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks

- **Fine-tuned/aligned base models against injection** — Meta's **SecAlign**
  (arXiv:2410.05451, preference-optimization-based defense) and follow-on **Meta SecAlign**
  (2025, "a secure foundation LLM against prompt injection attacks") train robustness directly
  into the model. SecAlign reports attack success under 10% (an upper bound) against
  optimization-based attacks; Meta SecAlign is arXiv:2507.02735. *[corrected 2026-10-10]* Related: **PromptArmor** (arXiv:2507.15219) uses an off-the-shelf LLM as a
  pre-filter to detect/strip injected instructions from input before the agent processes it;
  **DefensiveTokens** (arXiv:2507.07974) adds a small number of trained defensive tokens rather
  than fine-tuning the whole model.

---

## Benchmarks

- **AgentDojo** — dynamic environment for evaluating indirect prompt injection attacks/defenses
  on LLM agents across four scenario domains (workspace, Slack, travel, banking): 97 realistic
  user tasks, 629 security test cases; longer, more realistic multi-tool trajectories than
  InjecAgent. Used as the primary benchmark CaMeL is evaluated against.
  Debenedetti et al., arXiv:2406.13352 (https://arxiv.org/abs/2406.13352).

- **InjecAgent** — single-step benchmark (average trajectory length 1) covering direct-
  harm and data-stealing injection scenarios. Simpler/narrower than AgentDojo. *[corrected
  2026-10-10: token-length statistics given earlier could not be found in any source and were removed.]*

- **Tensor Trust** — Toyer et al., *Tensor Trust: Interpretable Prompt Injection Attacks from an
  Online Game*, arXiv:2311.01011 (ICLR 2024). A crowdsourced dataset from an online game: 126,000+
  prompt injection attacks and 46,000+ prompt-based "defenses" in the arXiv version (the ICLR 2024
  version reports 563k attacks / 118k defenses), covering **prompt extraction**
  (get the model to reveal enough of its instructions/access code to guess a secret) and **prompt
  hijacking** (override the defense outright to force a target response, without ever learning
  the secret). Shown to generalize to deployed, non-game LLM applications.
  https://arxiv.org/abs/2311.01011

- Other benchmarks surfaced but not deeply reviewed in this sweep (noted for completeness,
  unverified in depth): **WAInjectBench** (arXiv:2510.01354, web-agent-focused injection
  detection benchmarking) and **AgentDyn** (arXiv:2602.03117, a "dynamic open-ended benchmark").

---

## Surveys

- **arXiv:2510.06445**, *A Survey on Agentic Security: Applications, Threats and Defenses* —
  surveys LLM agents in cybersecurity (applications, threats, defenses; 260+ papers). *[corrected
  2026-10-10: its abstract does not mention benchmarks.]* https://arxiv.org/pdf/2510.06445 . I was not able to fetch/read the full
  paper text in this sweep (only a search-summary abstraction) — **treat the "conclusions" as
  unverified beyond "it exists and covers this scope."**

- **arXiv:2605.30777**, *What Breaks When LLMs Code? Characterizing Operational Safety Failures
  of Agentic Code Assistants* — this is the paper matching that identifier; note it is about
  **operational safety failures during benign use** (environment breakage, fabricated success
  reports), not specifically an adversarial-prompt-injection survey. Methodology: screened 68,816
  papers across 22 venues, curated 185 safety-relevant studies, and mined 16,586 GitHub issues
  from widely-deployed LLM coding tools, manually confirming 547 genuine safety failures. Authors: Al Hasan & Biswas (2026). Key finding:
over 65% of incidents arise during routine bug-fix and setup/configuration work in benign use.
  https://arxiv.org/abs/2605.30777 — **Flag: the task brief describes this as a security-relevant
  survey to check; I confirmed the paper exists at that exact ID, but its scope is broader/
  different (operational-safety, not injection-specific) than the "instruction hierarchy conclusion"
  framing might suggest — do not over-cite it as a prompt-injection defense survey.**

---

## Gaps / uncertainties

- Neither Anthropic, Google, nor Microsoft issued a CVE or public security advisory for the
  original April 2026 "Comment and Control" cross-vendor finding (CSA note #1) despite a
  self-assigned 9.4 CVSS on the Claude Code variant — this is a disclosure-process gap the CSA
  authors explicitly call out, and it means there is no vendor-authoritative postmortem to cite
  for that specific incident, only the CSA note and secondary press coverage.
- No source identifies a specific version as the remediation of the April 2026 finding (per the
  fact-check, SecurityWeek reports Anthropic's response was to disallow the `ps` tool).
  *[corrected 2026-10-10; see "What changed".]*
- Anthropic's Trajectory-Labs-commissioned auto-mode evaluation (0/720 successful attacks) is a
  vendor-commissioned study on a vendor-selected held-out scenario set; it is not evidence that
  the CI/CD-harness class of vulnerabilities in CSA note #2 (validator bypasses, allowlist
  enforcement gaps, covert side channels) is now closed — those are harness/plumbing bugs
  independent of how good the model's judgment is, and the CSA note's own framing ("the harness
  is the code between the model and the real world... each of these vulnerabilities lived in that
  harness") argues classifier-based judgment defenses do not address this bug class at all.
  https://simonwillison.net/2026/Aug/8/auto-mode/
- I could not find a specific, dated Anthropic engineering blog post/postmortem that walks through
  a fix for "PR title inserted directly into system prompt" as an architectural change (e.g.
  "PR titles are now delivered only inside tool_result / delimited blocks in Claude Code Security
  Review specifically") — the general platform-level `tool_result`/JSON-encoding guidance exists
  (verified, see above) but I did not verify it has been retrofitted into the Claude Code Security
  Review GitHub Action's own prompt-construction code specifically.
- *[corrected 2026-10-10]* Numeric robustness claims, now checked against the papers: ReasAlign
  reports 3.6% attack success (arXiv:2601.10173); arXiv:2510.09023 bypassed 12 published defenses,
  most at >90% attack success (the source of the ">90%" figure; it does not mean 90% of defenses
  fail); arXiv:2503.00061 bypassed all 8 defenses it evaluated (ASR >50% each).
- WAInjectBench/AgentDyn content was not reviewed in depth.

---

## Full source list

Primary CSA disclosures:
- https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-cicd-secrets-20260808-csa/

CVE / advisory / news coverage:
- https://advisories.gitlab.com/npm/@anthropic-ai/claude-code/CVE-2026-54316/
- https://nvd.nist.gov/vuln/detail/CVE-2026-54316
- https://github.com/InertFluid/cve-2026-54316-lab
- https://www.secopsolution.com/blog/claude-code-cve-2026-54316-patch
- https://thehackernews.com/2026/08/claude-code-and-gemini-cli-flaws-let.html
- https://vulnerability.circl.lu/vuln/cve-2026-12537
- https://cybersecuritynews.com/critical-gemini-cli-vulnerability/
- https://gbhackers.com/critical-google-gemini-cli-flaw/
- https://cyberpress.org/critical-gemini-cli-vulnerability/
- https://cve.threatint.eu/CVE/CVE-2026-12537
- https://thehackernews.com/2026/06/claude-code-github-action-flaw-let-one.html
- https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/
- https://pluto.security/blog/claude-code-vulnerability/
- https://www.gecko.security/blog/claude-code-security-review-guide

Anthropic primary documentation (fetched directly):
- https://code.claude.com/docs/en/security
- https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks

Auto-mode default announcement and coverage:
- https://claude.com/blog/auto-mode-default-in-claude-code
- https://simonwillison.net/2026/Aug/8/auto-mode/
- https://www.helpnetsecurity.com/2026/08/10/anthropic-claude-code-auto-mode/
- https://techcrunch.com/2026/08/09/anthropic-is-turning-claude-codes-auto-mode-on-by-default/

Defense technique sources:
- https://arxiv.org/pdf/2403.14720 (Spotlighting, Hines et al. 2024)
- https://www.microsoft.com/en-us/research/publication/defending-against-indirect-prompt-injection-attacks-with-spotlighting/
- https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks
- https://openai.com/index/the-instruction-hierarchy/
- https://simonwillison.net/2024/Apr/23/the-instruction-hierarchy/
- https://arxiv.org/pdf/2606.10860 (gravity-weighted DPO instruction hierarchy)
- https://arxiv.org/pdf/2606.07808 (where instruction hierarchy breaks)
- https://arxiv.org/pdf/2503.18813 (CaMeL, "Defeating Prompt Injections by Design")
- https://simonwillison.net/2025/Apr/11/camel/
- https://github.com/google-research/camel-prompt-injection
- https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/
- https://arxiv.org/pdf/2506.08837 (design patterns for securing LLM agents)
- https://arxiv.org/pdf/2503.00061 (adaptive attacks break defenses)
- https://arxiv.org/pdf/2606.10749 (Toward Secure LLM Agents)
- https://arxiv.org/html/2606.04990v1 (From Agent Traces to Trust)
- https://arxiv.org/html/2603.22868v2 (Agent-Sentry)
- https://arxiv.org/html/2606.04329v1 (From Untrusted Input to Trusted Memory)
- https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
- https://arxiv.org/pdf/2410.05451 (SecAlign)
- https://arxiv.org/pdf/2507.15219 (PromptArmor)
- https://arxiv.org/pdf/2507.07974 (DefensiveTokens)
- https://arxiv.org/pdf/2605.01462 (LocalAlign)

Benchmarks:
- https://arxiv.org/abs/2406.13352 (AgentDojo)
- https://arxiv.org/abs/2311.01011 (Tensor Trust)
- https://arxiv.org/pdf/2510.01354 (WAInjectBench)
- https://arxiv.org/html/2602.03117v1 (AgentDyn)

Surveys:
- https://arxiv.org/pdf/2510.06445 (A Survey on Agentic Security)
- https://arxiv.org/abs/2605.30777 (What Breaks When LLMs Code?)
