#!/bin/bash
# Copyright (C) 2026 TaKeN.PL Usługi Informatyczne Marek Królikowski
# Original author: Marek Królikowski (TaKeN)
# Original project: https://github.com/takenek/impersonate
# SPDX-License-Identifier: AGPL-3.0-or-later
# See LICENSE and COPYRIGHT for the license and the AGPL section 7 attribution terms.
#
# Checks every tracked lockfile against the advisory databases of Packagist (composer audit) and
# npm (npm audit). Packagist also has the advisories that projects publish only in their own
# repository, which the GitHub advisory database (used by Dependabot) may get days later or never.
# Abandoned Composer packages are reported only.
#
# Exit status 1 if an advisory applies to a lockfile. For a release tag (GITHUB_REF_TYPE=tag) only
# the lockfiles that the release archive is built from count (package-lock.json: the Handlebars
# compiler of the shipped templates); an advisory in a lockfile of the QA tools or tests is then a
# warning: a release tag cannot be moved, and that advisory does not reach the archive.
#
#   tests/ci/audit-lockfiles.sh        (needs composer and npm)
set -uo pipefail
archive_locks=" package-lock.json "
rc=0
fail() { # fail <lockfile> <message>
	if [ "${GITHUB_REF_TYPE:-}" = tag ] && [[ $archive_locks != *" $1 "* ]]; then
		echo "::warning::$1: $2 (not part of the release archive)"
	else
		echo "::error::$1: $2"
		rc=1
	fi
}
cd "$(dirname "$0")/../.." || exit 2
for lock in $(git ls-files -- composer.lock '*/composer.lock'); do
	echo "::group::$lock"
	composer audit --locked --no-plugins --abandoned=report --format=plain --working-dir="$(dirname "$lock")" \
		|| fail "$lock" "composer audit reports an advisory"
	echo "::endgroup::"
done
for lock in $(git ls-files -- package-lock.json '*/package-lock.json'); do
	echo "::group::$lock"
	(cd "$(dirname "$lock")" && npm audit --package-lock-only --audit-level=low) \
		|| fail "$lock" "npm audit reports an advisory"
	echo "::endgroup::"
done
exit "$rc"
