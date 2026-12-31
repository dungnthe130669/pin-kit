.PHONY: physical stress dist ci release-dry-run rc-report demo-controls bench-mock real-smoke test hygiene e2e e2e-run demo conformance lint install-check adversarial speed
hygiene:
	python3 scripts/hygiene.py

lint:
	python3 scripts/lint.py

e2e:
	python3 -m unittest tests.test_e2e -v

# kit-run lifecycle matrix: every adapter x every scenario on mock-agent
e2e-run:
	python3 tests/e2e_run_matrix.py

demo:
	$(MAKE) -C deployments/example demo

test: hygiene lint conformance
	./tests/run.sh

conformance:
	python3 bin/kit-conformance

# replay speed of this tree against BASE (git ref or kit directory) on this host; not part of `make test`.
# The script exits 1 for slower and 2 for no comparison; make reports either as a failure ("Error 1" / "Error 2").
speed:
	@test -n "$(BASE)" || { echo "make speed: BASE is missing, use: make speed BASE=<previous main>" >&2; exit 2; }
	python3 scripts/speed_gate.py --base "$(BASE)"

# fresh venv under /tmp, editable install, every console script --help, then selftests from the INSTALLED copy
install-check:
	./scripts/install-check.sh

# opt-in: real agent calls (cost real tokens). KIT_REAL=1 make real-smoke [ADAPTER=claude-code]
real-smoke:
	python3 scripts/real_smoke.py --adapter $(or $(ADAPTER),claude-code) $(if $(TIER),--tier $(TIER)) $(if $(ONLY),--only $(ONLY))

# kit-bench harness self-test: 12 synthetic cases x {oracle, noop, wrong-fix} mock solvers (no model, no network)
bench-mock:
	python3 scripts/bench_mock.py

# offline walk-through of the enterprise controls (gate, secret redaction, policy_violation, audit tamper detection)
demo-controls:
	./scripts/demo_controls.sh

# 1.0 release-candidate report: runs the named test modules, maps docs/STABILITY.md + REAL-VALIDATION.md evidence, exits 1 while blockers remain
rc-report:
	python3 scripts/rc_report.py

# sdist + wheel built in a /tmp venv, metadata/contents verified, wheel installed in a second clean venv + install-check against it
dist:
	./scripts/dist.sh

# exactly what CI runs (.github/workflows/ci.yml calls scripts/ci.sh)
ci:
	./scripts/ci.sh

# tag + build in a throwaway clone, print the owner's manual release steps; pushes/uploads nothing
release-dry-run:
	./scripts/release.sh --dry-run

# cancel/timeout/orphan-recover/resume cells x100 each, in parallel under CPU load (mock-agent only); must report 0 failures
stress:
	python3 scripts/stress.py --n $(or $(N),100)

# every review-derived regression suite (independent re-reviews #1-#7) + the seeded fuzz/property suite (2000 cases per surface), for the next reviewer to run in one command
adversarial:
	python3 -m unittest -v tests.test_review13 tests.test_kitp16 tests.test_kitp17 tests.test_kitp18 tests.test_kitp19 tests.test_kitp20 tests.test_kitp21 tests.test_kitp22 tests.test_kitp23 tests.test_kitp24 tests.test_typefuzz tests.test_typefuzz_cover tests.test_guards tests.test_fuzz18 tests.test_autonomy_schemas tests.test_autonomy_gate tests.test_b6_roles tests.test_decision_log tests.test_b0b_review tests.test_backlog tests.test_wheel_data tests.test_b0c_review tests.test_evidence_store tests.test_b0d_review tests.test_b0e_review tests.test_b0f_review tests.test_b0g_review tests.test_b0h_review tests.test_b0i_review tests.test_b0k_review tests.test_h1_evidence tests.test_h1b_review tests.test_h1c_review tests.test_gitdir tests.test_gitdir_s1c2 tests.test_gitdir_s1c3 tests.test_gitdir_r1fix tests.test_bsh tests.test_bsh_s1b tests.test_bsh_runner tests.test_bsh_seccomp tests.test_no_runner tests.test_shadow_replay tests.test_shadow_dates tests.test_shadow_bash_map tests.test_shadow_fsguard tests.test_slash_prefix tests.test_gate_redteam tests.test_supervisor_cwd tests.test_b5_park_answer tests.test_torn_recovery tests.test_b7_goal_loop tests.test_b7_gate_hook

# real-process validation (no mocks of the OS): audit contention, lifecycle races under CPU load, forged start-time identity check
physical:
	python3 scripts/physical.py audit
	python3 scripts/physical.py races --n $(or $(N),200)
	python3 scripts/physical.py pidforge
