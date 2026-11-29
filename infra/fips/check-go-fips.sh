#!/bin/sh
# Refuse a GOFIPS140 value the toolchain in use cannot build as its validated
# copy (go.dev/doc/security/fips140). Usage: check-go-fips.sh <GOFIPS140>
set -eu
want="$1"
gv=$(go env GOVERSION)
minor=$(printf '%s' "$gv" | sed -n 's/^go1\.\([0-9][0-9]*\).*/\1/p')
patch=$(printf '%s' "$gv" | sed -n 's/^go1\.[0-9][0-9]*\.\([0-9][0-9]*\).*/\1/p')
patch=${patch:-0}
fail() { echo "check-go-fips: $*" >&2; exit 1; }
[ -n "$minor" ] || fail "cannot read the Go version from '$gv'"
case "$want" in
  v1.0.0)
    # CMVP #5247: Go 1.24.8+, 1.25.2+, 1.26+.
    case "$minor" in
      24) [ "$patch" -ge 8 ] || fail "$gv has an earlier iteration of v1.0.0; need 1.24.8+" ;;
      25) [ "$patch" -ge 2 ] || fail "$gv has an earlier iteration of v1.0.0; need 1.25.2+" ;;
      *) [ "$minor" -ge 26 ] || fail "$gv predates v1.0.0" ;;
    esac ;;
  v1.26.0)
    # CMVP #5581: Go 1.26.12+, 1.27.5+, 1.28+.
    case "$minor" in
      26) [ "$patch" -ge 12 ] || fail "$gv has an earlier iteration of v1.26.0 (not the CMVP #5581 copy); need 1.26.12+" ;;
      27) [ "$patch" -ge 5 ] || fail "$gv has an earlier iteration of v1.26.0 (not the CMVP #5581 copy); need 1.27.5+" ;;
      *) [ "$minor" -ge 28 ] || fail "$gv predates v1.26.0" ;;
    esac ;;
  *) fail "GOFIPS140=$want is not a validated module version (v1.0.0 or v1.26.0)" ;;
esac
found=""
for z in "$(go env GOROOT)/lib/fips140/${want}.zip" "$(go env GOROOT)/lib/fips140/${want}"-*.zip; do
  [ -f "$z" ] && found="$z"
done
[ -n "$found" ] || fail "$gv does not ship lib/fips140/${want}*.zip"
echo "check-go-fips: $gv builds GOFIPS140=$want"
