PYTHON ?= python3
PYCHECK = $(PYTHON) -B
PREFIX_BIN ?= $(HOME)/.local/bin
COPILOT_SKILLS ?= $(HOME)/.copilot/skills
AGENTS_SKILLS ?= $(HOME)/.agents/skills

.PHONY: ci check-no-keys svg-check skill-check demo install install-check export-check test

ci: check-no-keys svg-check skill-check demo install-check export-check test

check-no-keys:
	$(PYCHECK) scripts/export_public.py --keys-only

svg-check:
	$(PYCHECK) scripts/export_public.py --svg-only

skill-check:
	$(PYCHECK) scripts/validate_skill.py --json

demo:
	$(PYCHECK) scripts/tarebeam_demo.py

install:
	@for link in "$(PREFIX_BIN)/tarebeam" "$(COPILOT_SKILLS)/tarebeam" "$(AGENTS_SKILLS)/tarebeam"; do \
		if [ -e "$$link" ] && [ ! -L "$$link" ]; then \
			printf 'Refusing to replace %s (not a symlink)\n' "$$link" >&2; exit 1; \
		fi; \
	done
	mkdir -p "$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"
	ln -sfn "$(CURDIR)/scripts/tarebeam.py" "$(PREFIX_BIN)/tarebeam"
	@skill_src="$(CURDIR)"; \
	if [ -f "$(CURDIR)/skills/tarebeam/SKILL.md" ]; then skill_src="$(CURDIR)/skills/tarebeam"; fi; \
	ln -sfn "$$skill_src" "$(COPILOT_SKILLS)/tarebeam"; \
	ln -sfn "$$skill_src" "$(AGENTS_SKILLS)/tarebeam"
	@printf 'Installed tarebeam CLI -> %s/tarebeam\nInstalled skill links -> %s/tarebeam, %s/tarebeam\n' \
		"$(PREFIX_BIN)" "$(COPILOT_SKILLS)" "$(AGENTS_SKILLS)"

install-check:
	@set -eu; mkdir -p .build; mkdir .build/install-check; \
		trap 'rm -r .build/install-check; rmdir .build 2>/dev/null || true' EXIT; \
		./install.sh --dest .build/install-check/bundle; \
		PYTHON="$(PYTHON)" .build/install-check/bundle/scripts/tarebeam --version; \
		PYTHON="$(PYTHON)" .build/install-check/bundle/scripts/tarebeam inspect .build/install-check/bundle/SKILL.md; \
		$(MAKE) install PREFIX_BIN=.build/install-check/bin COPILOT_SKILLS=.build/install-check/copilot \
			AGENTS_SKILLS=.build/install-check/agents; \
		.build/install-check/bin/tarebeam --version; \
		test -f .build/install-check/copilot/tarebeam/SKILL.md; \
		test -f .build/install-check/agents/tarebeam/SKILL.md

export-check:
	$(PYCHECK) scripts/export_public.py --check

test:
	$(PYCHECK) -m unittest discover -s evals
