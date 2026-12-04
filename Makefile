BIN := saarbar
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/canarytech-io/saarbar/internal/logging.Version=$(VERSION)
IMAGE := saarbar:latest

# What the deployment checks about itself, on the first of each month.  The units are
# system ones: the check reads the docker socket, and a production host runs it with no one
# logged in.
SELFCHECK_UNIT := saarbar-selfcheck
SELFCHECK_SCHEDULE := monthly
SELFCHECK_UNITDIR := /etc/systemd/system

# Installing the timer needs systemd; the check itself needs only sh, docker and curl and
# runs anywhere.  The guard comes before the targets ask for root, so a host that cannot
# take the timer says so rather than prompting for a password it has no use for.
SYSTEMCTL := $(shell command -v systemctl 2>/dev/null)
define needs-systemd
	@[ -n "$(SYSTEMCTL)" ] || { \
	  echo "$@: this is $$(uname -s) with no systemctl on the path, and the timer is a" >&2; \
	  echo "  systemd unit.  'make selfcheck' runs the check itself on any host." >&2; \
	  exit 1; }
endef

# What the image is built from.  Rebuilding when none of it changed only restamps the same
# binary, and the deployment configuration is a bind mount that no image carries.
SOURCES := $(shell git ls-files cmd internal go.mod go.sum Dockerfile 2>/dev/null)
BUILT := .built

.PHONY: build test lint up image image-amd64 clean force install-claude \
	selfcheck selfcheck-install selfcheck-uninstall selfcheck-status

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/saarbar

# One package at a time: the race detector building packages side by side needs more
# memory than a small machine has.
test:
	GOFLAGS=-p=1 go test -race ./...

# gofmt -l reports a file and succeeds, so what it prints is what decides.  It reads cmd and
# internal: the rest of the tree holds no Go this project wrote.
lint:
	@unformatted="$$(gofmt -l cmd internal)"; \
	if [ -n "$$unformatted" ]; then \
	  echo "$$unformatted"; \
	  echo "lint: not formatted; gofmt -w fixes each file above" >&2; \
	  exit 1; \
	fi
	GOFLAGS=-p=1 go vet ./...

# Runs the deployment in ./deploy, stamped with what the working tree reports.  The image
# is built only when something it is built from has changed; the container is recreated
# either way, which is what carries a changed configuration into the running server.
up: $(BUILT)
	SAARBAR_VERSION=$(VERSION) docker compose up -d --force-recreate

$(BUILT): $(SOURCES) .version
	SAARBAR_VERSION=$(VERSION) docker compose build
	@touch $@

# The version is compiled into the binary, so a commit changes what the image should carry
# even when no file it is built from did.  This holds what was last built, rewritten only
# when the version differs, so the build depends on the value and not on the time it was
# last read.
.version: force
	@[ "$$(cat $@ 2>/dev/null)" = "$(VERSION)" ] || echo "$(VERSION)" > $@

force:

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

# The base image is published for both architectures, and the Go builds, the scanner's
# among them, cross-compile, so this runs at native speed on either host.
image-amd64:
	docker buildx build --platform linux/amd64 --build-arg VERSION=$(VERSION) \
		-t $(IMAGE)-amd64 --load .

# Reports a scanner release newer than the pinned one, and the vulnerabilities in the built
# image.  Exits 1 when a newer release exists or the image has known vulnerabilities.
selfcheck:
	./scripts/saarbar-selfcheck.sh $(IMAGE)

# Installs the timer that runs the above, filling the templates with this checkout's paths
# and the image to scan.
selfcheck-install:
	$(needs-systemd)
	@sed -e 's|@ROOT@|$(CURDIR)|' \
	     -e 's|@SCRIPT@|$(CURDIR)/scripts/saarbar-selfcheck.sh|' \
	     -e 's|@IMAGE@|$(IMAGE)|' \
	     scripts/saarbar-selfcheck.service.in \
	  | sudo tee $(SELFCHECK_UNITDIR)/$(SELFCHECK_UNIT).service >/dev/null
	@sed -e 's|@SCHEDULE@|$(SELFCHECK_SCHEDULE)|g' \
	     -e 's|@UNIT@|$(SELFCHECK_UNIT)|' \
	     scripts/saarbar-selfcheck.timer.in \
	  | sudo tee $(SELFCHECK_UNITDIR)/$(SELFCHECK_UNIT).timer >/dev/null
	sudo systemctl daemon-reload
	sudo systemctl enable --now $(SELFCHECK_UNIT).timer
	@echo "$(SELFCHECK_UNIT) runs $(SELFCHECK_SCHEDULE); read it with journalctl -u $(SELFCHECK_UNIT)"

selfcheck-uninstall:
	$(needs-systemd)
	-sudo systemctl disable --now $(SELFCHECK_UNIT).timer
	sudo rm -f $(SELFCHECK_UNITDIR)/$(SELFCHECK_UNIT).service \
		$(SELFCHECK_UNITDIR)/$(SELFCHECK_UNIT).timer
	sudo systemctl daemon-reload

# When the timer next fires, and the verdict of the last run.
selfcheck-status:
	$(needs-systemd)
	@systemctl list-timers --all $(SELFCHECK_UNIT).timer --no-pager \
		|| echo "$(SELFCHECK_UNIT) is not installed"
	@journalctl -u $(SELFCHECK_UNIT) --no-pager -n 200 2>/dev/null \
		| grep -E '(pinned |known vulnerabilities)' | tail -n 2 \
		|| echo "nothing reported yet"

# Links this repository's Claude Code skills into the user's own, so they follow the checkout.
CLAUDE_SKILLS := $(HOME)/.claude/skills
install-claude:
	mkdir -p $(CLAUDE_SKILLS)
	for d in claude/skills/*/; do ln -sfn $(CURDIR)/$$d $(CLAUDE_SKILLS)/$$(basename $$d); done

clean:
	rm -f $(BIN) $(BUILT) .version
