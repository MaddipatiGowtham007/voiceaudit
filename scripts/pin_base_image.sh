#!/usr/bin/env sh
# Resolve the current digest of the base image and pin it in the Dockerfile.
# Run once (needs Docker + network), review the diff, commit before the deadline.
set -eu
IMAGE="${1:-python:3.13-slim}"
docker pull "$IMAGE" >/dev/null
DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' "$IMAGE")   # e.g. python@sha256:...
TAG_AND_DIGEST="${IMAGE}@${DIGEST#*@}"
sed -i.bak "s|^ARG PYTHON_IMAGE=.*|ARG PYTHON_IMAGE=${TAG_AND_DIGEST}|" Dockerfile && rm -f Dockerfile.bak
echo "pinned: ${TAG_AND_DIGEST}"
grep '^ARG PYTHON_IMAGE' Dockerfile
