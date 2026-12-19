#!/bin/bash
# Copyright (C) 2026 TaKeN.PL Usługi Informatyczne Marek Królikowski
# Original author: Marek Królikowski (TaKeN)
# Original project: https://github.com/takenek/impersonate
# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE and COPYRIGHT for the license and the AGPL section 7 attribution terms.
#
# Fetches the release archive that job "release-build" of this workflow run uploaded, and accepts
# it only if it is the archive that job built: its SHA-256 must be the one the job passed on as a
# job output (which no other job can change), and so must the .sha256 file next to it. The jobs
# that install the archive or publish it use this instead of trusting the stored artifact.
#
# Needs GH_TOKEN with "actions: read" and the GitHub Actions variables GITHUB_RUN_ID and
# GITHUB_REPOSITORY.
#
#   tests/ci/fetch-release-archive.sh 1.0.5 <sha256 from job release-build> "$RUNNER_TEMP/release"
set -euo pipefail
version=${1:?version}
sha256=${2:?SHA-256 of the archive}
dir=${3:?directory}

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $version" >&2; exit 1; }
[[ $sha256 =~ ^[0-9a-f]{64}$ ]] || { echo "not a SHA-256: $sha256" >&2; exit 1; }
archive="impersonate-$version.tar.gz"

rm -rf "$dir"
mkdir -p "$dir"
gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" --name "impersonate-$version" --dir "$dir"

# exactly the archive and its checksum file, both regular files
found=$(cd "$dir" && find . -mindepth 1 -printf '%y %P\n' | LC_ALL=C sort)
expected=$(printf 'f %s\nf %s.sha256\n' "$archive" "$archive" | LC_ALL=C sort)
if [ "$found" != "$expected" ]; then
	printf 'the artifact holds other files than %s and %s.sha256:\n%s\n' "$archive" "$archive" "$found" >&2
	exit 1
fi
echo "$sha256  $dir/$archive" | sha256sum --check --strict -
if [ "$(cat "$dir/$archive.sha256")" != "$sha256  $archive" ]; then
	echo "$archive.sha256 does not hold the SHA-256 that job release-build computed" >&2
	exit 1
fi
echo "$archive is the archive job release-build built (SHA-256 $sha256)"
