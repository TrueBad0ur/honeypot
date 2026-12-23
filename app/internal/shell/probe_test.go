package shell

import (
	"strings"
	"testing"
)

func TestShellUtilityProbe(t *testing.T) {
	s := NewSession("root", "debian-prod-01", personas[0])
	script := `echo check_deadbeef_begin; _filter_find_utility() { _filter_name=$1; shift; if _filter_try "$_filter_name" "$@"; then return 0; fi; _filter_resolved=$(which "$_filter_name" 2>/dev/null) || _filter_resolved=; case "$_filter_resolved" in /*) if _filter_try "$_filter_resolved" "$@"; then return 0; fi ;; esac; for _filter_dir in /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /bin /sbin; do _filter_path=$_filter_dir/$_filter_name; if [ "$_filter_path" = "$_filter_resolved" ]; then continue; fi; if _filter_try "$_filter_path" "$@"; then return 0; fi; done; return 1; }; _filter_try() { "$@" </dev/null >/dev/null 2>&1; }; for _filter_utility in uname true cat sort head tail wc date; do if ! _filter_find_utility "$_filter_utility"; then printf '%s\n' utility-failed; exit 1; fi; done; printf '%s\n' utilities-ok;`
	out := s.Emulate(script)
	if strings.Contains(out, "utility-failed") || !strings.Contains(out, "utilities-ok") || !strings.Contains(out, "check_deadbeef_end:0") {
		t.Fatalf("utility probe output = %q", out)
	}
}
