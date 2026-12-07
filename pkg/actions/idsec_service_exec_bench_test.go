package actions

import (
	"os"
	"testing"

	"github.com/spf13/cobra"
)

// BenchmarkDefineExecAction measures building the real exec tree, which every
// CLI invocation does. The defaultFlagName cache is cleared each iteration so
// a fresh process is modelled.
func BenchmarkDefineExecAction(b *testing.B) {
	orig := os.Args
	os.Args = []string{"idsec", "exec"}
	defer func() { os.Args = orig }()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		resetSflagsNameCacheForTest()
		if err := NewIdsecServiceExecAction(nil).DefineExecAction(&cobra.Command{Use: "exec"}); err != nil {
			b.Fatal(err)
		}
	}
}
