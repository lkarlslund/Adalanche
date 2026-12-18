package collect

import (
	"testing"
	"unicode/utf16"
)

func TestUTF16PtrToStringNReadsExactlyN(t *testing.T) {
	// No terminator after the first n units: the reader must stop at n.
	buf := utf16.Encode([]rune("SeDebugPrivilegeX"))
	if got := UTF16PtrToStringN(&buf[0], len(buf)-1); got != "SeDebugPrivilege" {
		t.Fatalf("got %q, want %q", got, "SeDebugPrivilege")
	}
	if got := UTF16PtrToStringN(&buf[0], 0); got != "" {
		t.Fatalf("n=0: got %q, want empty", got)
	}
	if got := UTF16PtrToStringN(nil, 5); got != "" {
		t.Fatalf("nil: got %q, want empty", got)
	}
}
