#!/bin/sh
# Builds DomainChecker.exe. Requires Go, and go install github.com/tc-hib/go-winres@v0.3.3
set -e
cd "$(dirname "$0")"
(cd app && go-winres make --arch amd64)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui" -o DomainChecker.exe ./app
