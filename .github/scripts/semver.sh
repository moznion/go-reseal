#!/usr/bin/env bash
# The version of a Go module as the scripts next to this file accept it. It
# is read with "source"; nothing runs when it is executed.
#
#   semver_parse <version>
#
# succeeds when the version is "v" and a semantic version without build
# metadata: three numbers without leading zeros and, after a hyphen, any
# number of identifiers of letters, digits and hyphens with dots between
# them, of which none is empty and none that is a number has a leading zero
# (v1.2.3-0, v1.2.3-rc.1 and v1.2.3-01a, but not v1.2.3-01 or
# v1.2.3-rc.01). The go command does not resolve any other spelling. It
# sets semver_major to the first number and semver_prerelease to "true" or
# to nothing.
# shellcheck disable=SC2034 # the scripts that read this file use both
semver_parse() {
  local number='(0|[1-9][0-9]*)'
  local identifier='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
  local pattern="^v$number\\.$number\\.$number(-$identifier(\\.$identifier)*)?\$"
  semver_major='' semver_prerelease=''
  [[ $1 =~ $pattern ]] || return 1
  semver_major=${BASH_REMATCH[1]}
  semver_prerelease=${BASH_REMATCH[4]:+true}
}
