# Copyright 2026 Michael Shields. Licensed under the Apache License, Version 2.0.

.PHONY: lint test build fmt ci docker-ci

lint: actions-lock-verify-local
	just lint

test:
	just test

build:
	just build

fmt:
	just fmt

ci:
	-cargo test -- --nocapture --test-threads=1 test_watcher_reaped_when_shell_dies test_archived_lookup_killed_on_shell_exit test_archived_lookup_starts_after_cd_from_widget test_watcher_not_started_when_temporary
	-cargo test -- --nocapture test_watcher_reaped_when_shell_dies test_archived_lookup_killed_on_shell_exit test_archived_lookup_starts_after_cd_from_widget

docker-ci:
	docker build -t git-prompt-watcher-test -f tests/Dockerfile .
	docker run --rm git-prompt-watcher-test

.PHONY: actions-lock-install actions-lock actions-lock-verify-local actions-lock-verify

actions-lock-install:
	gh extension install github/gh-actions-lock --pin v0.5.1 --force

actions-lock:
	gh actions-lock --no-interactive

actions-lock-verify-local:
	gh actions-lock --verify-local

actions-lock-verify:
	gh actions-lock --verify
