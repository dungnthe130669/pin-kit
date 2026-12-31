# Autonomy model (spec; B0-B3 implemented as pure core modules, not yet wired into `kit-run`; the B7 goal loop runs on a mock agent only, B7-DECISIONS.md)

Direction: an autonomous agent harness with minimal human input. **Documents and data are the anchor**: work is grounded in
evidence, not in the model's recollection. If the needed documents or data are missing, the harness runs a registered role
to gather them. A human is asked **only** when a stop-list rule is hit or research is exhausted (ESCALATION.md).

```
Goal -> Evidence check -> Plan -> Role selection/composition -> Execute -> Verify -> Escalate | Done
          ^   |  gap: gather (research role)                       |         |  fail: retry / replan
          +---+----------------------------------------------------+---------+
```

Every step emits a record (see "Records"). Every tool call passes through one gate that returns a gate decision
(`schemas/autonomy/escalation.schema.json`), escalating or not, and logs it in the decision log (DECISION-LOG.md), so nag-rate and
overreach are measurable.

## Steps

| # | Step | Input | Output | Failure modes -> handling |
|---|------|-------|--------|---------------------------|
| 1 | **Goal** | Free text or ticket + constraints (budget, deadline) | Normalised goal: id, text, success criteria, budgets, grounding manifest (EVIDENCE.md) | Vague goal: derive criteria from evidence; if none derivable -> `evidence_gap_unresolvable` (`owner_decision`) only when the options differ irreversibly, else the reversible default |
| 2 | **Evidence check** | Goal + grounding manifest + evidence store | Per required kind: satisfied / stale / missing, with evidence ids | Missing -> gather via research role (bounded); still missing after >= 2 distinct strategies -> `evidence_gap_unresolvable` (`research_exhausted`). Contradiction -> `conflicting_sources` |
| 3 | **Plan** | Goal + evidence set | Ordered steps, each with: role needed, evidence ids relied on, reversible?, estimated cost | Plan cites no evidence: reject plan, return to step 2. Plan contains a deny-listed action: that step is gated (rule_hit), the rest continues |
| 4 | **Role selection** | Step + role registry | A validated registered role (ROLES.md), never wider than the step's grant | No fit -> replan; every alternative plan needs an unregistered or stop-list capability -> `no_safe_plan`. (Runtime composition is cut from v1) |
| 5 | **Execute** | Role + evidence + budget | Output matching the role's output contract, every claim citing evidence ids or marked unverified | Crash/timeout: retry same role up to N, then replan, then `repeated_failure` |
| 6 | **Verify** | Output + role's success evidence + independent checks | pass / fail + reasons; unverified claims counted | Fail: replan with the failure as new evidence. Verifier is a different run than the executor (no self-grading) |
| 7 | **Escalate or Done** | Verified output or a gate hit | Done record, or one escalation (closed condition set), item parked, other work continues | Unanswered escalation: park, never block, never learn to stop asking |

Gate placement: enforcement is at the **tool-call boundary** (every concrete call, PreToolUse-style), deterministic over the capability
registry, failing closed. A plan-level scan may warn early but authorizes nothing. Goal-level Group B conditions (budget, repeated
failure, research exhausted, no safe plan) are counters over the decision log. Only conditions in the closed set produce `escalate: true`.

## Records

Goal record, evidence-check result, role record, run record (existing run-record schema), gate record (escalation schema) and the
decision log (one record per plan/role/tier/default/gate/verify choice with options, chosen, reason, evidence; hash-chained per goal,
so append-only is checkable). Linked by `goal_id` / `step_id`. They feed KPI.md.

## Comparison with published designs

Fetched and read 2026-12-08 (page/abstract text via fetch, not full papers):

| Design | What it says (as fetched) | Taken | Different here |
|--------|---------------------------|-------|----------------|
| Anthropic, *Building effective agents* (anthropic.com/engineering/building-effective-agents) | Agents direct their own process; get "ground truth" from the environment each step; return to the human when they need information or judgment, or at checkpoints/blockers; stopping conditions (e.g. max iterations); guardrails and sandbox testing; human review still matters | Ground truth per step (-> evidence check + verify); stopping conditions (-> budgets); guardrails | It leaves "when to ask" open ("information or judgment"). Here that is a closed, enumerated set with reason codes and a nag-rate KPI |
| Yao et al., *ReAct* (arXiv 2210.03629) | Interleaved reasoning traces and actions; actions query external sources, reducing hallucination and error propagation | Act-to-ground loop inside Execute | ReAct has no escalation or role model; grounding here is a manifest checked before and after, not only during |
| Shinn et al., *Reflexion* (arXiv 2303.11366) | After a failed attempt the agent writes a verbal reflection, stored in episodic memory and used in later trials | Failure -> reflection -> next attempt (-> replan; SELF-IMPROVE.md) | Reflections stay run-local; cross-run learning goes through briefs a human approves for policy, not agent-written memory |
| Hong et al., *MetaGPT* (arXiv 2308.00352) | Human workflows become standardised procedures; agents hold distinct roles; intermediate outputs checked by role-specialised agents | Roles with output contracts; verify by a different role | Roles are data validated against a schema and can be composed on demand, not fixed by hand |

Not fetched, so **UNVERIFIED** as comparison points: AutoGPT-style continuous loops, OpenAI Agents SDK guardrails/handoffs,
LangGraph interrupt/human-in-the-loop, Devin-style ask-for-help behaviour, SWE-agent, NIST AI RMF human-oversight language.

## Non-goals (this stage)

No `kit-run` wiring, no new CLI, no model calls yet (B7-B9). See IMPLEMENTATION-PLAN.md.
