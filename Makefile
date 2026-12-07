.PHONY: test vet vulncheck gosec security

GOVULNCHECK_VERSION := v1.10.0
GOSEC_VERSION := v2.30.0

# The testcontainers reaper mounts the socket path inside the Docker VM, not the DOCKER_HOST path on the host.
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE ?= /var/run/docker.sock

test:
	go test ./...

vet:
	go vet ./...

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

gosec:
	go run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) ./...

security: vulncheck gosec
