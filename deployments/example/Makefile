# Reference deployment on mocks: no real agent, no network. Run from this directory.
KIT := ../..
STATE := state
.PHONY: demo calibrated-demo import-demo eval-demo clean
demo:
	@rm -rf $(STATE)/demo && $(KIT)/bin/kit-sim --out $(STATE)/demo --seed 42 --n 200 --days 7 >/dev/null
	@$(KIT)/bin/kit-kpi --records $(STATE)/demo/runs --include-synthetic
calibrated-demo:
	@rm -rf $(STATE)/calibrated && $(KIT)/bin/kit-sim --out $(STATE)/calibrated --seed 42 --n 1000 --calibration calibration.json >/dev/null
	@$(KIT)/bin/kit-kpi --records $(STATE)/calibrated/runs --include-synthetic
import-demo:
	@rm -rf $(STATE)/imported && $(KIT)/bin/kit-import --format lane-state --config import-lane-state.json --out $(STATE)/imported
	@$(KIT)/bin/kit-kpi --records $(STATE)/imported/runs
eval-demo:
	$(KIT)/bin/kit-eval --config eval/eval.json --tier sonnet
clean:
	rm -rf $(STATE)
