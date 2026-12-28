#!/bin/sh
# Produit DomaineChecker.exe. Prérequis : Go, et go install github.com/tc-hib/go-winres@v0.3.3
set -e
cd "$(dirname "$0")"
go-winres make --arch amd64
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui" -o DomaineChecker.exe .
