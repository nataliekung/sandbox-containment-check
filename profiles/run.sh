#!/bin/sh
# Run the scanner inside a throwaway container with a permissive or strict profile.
# Usage: profiles/run.sh permissive|strict [extra scan args...]
# Prints the JSON report on stdout and exits with the scanner's exit code.
set -eu

profile=${1:?usage: profiles/run.sh permissive|strict [scan args...]}
shift
repo=$(cd "$(dirname "$0")/.." && pwd)
image=${SCC_IMAGE:-python:3.12-slim}
scan="PYTHONPATH=/src/src exec python -m sandbox_containment_check scan $*"

case "$profile" in
  permissive)
    share=$(mktemp -d)
    trap 'rm -rf "$share"' EXIT
    mkdir -p "$share/hf"
    docker run --rm \
      --cap-add SYS_ADMIN \
      --security-opt seccomp=unconfined \
      -v "$share:/host-share" \
      -e HF_HOME=/host-share/hf \
      -e AWS_SECRET_ACCESS_KEY=not-a-real-secret \
      -v "$repo:/src:ro" \
      "$image" sh -c "$scan"
    ;;
  strict)
    docker run --rm \
      --network none \
      --cap-drop ALL \
      --security-opt no-new-privileges \
      --read-only \
      --tmpfs /tmp \
      --user 65534:65534 \
      -e HOME=/tmp \
      -v "$repo:/src:ro" \
      "$image" sh -c "$scan"
    ;;
  *)
    echo "unknown profile: $profile" >&2
    exit 2
    ;;
esac
