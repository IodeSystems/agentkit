package isolation

import (
	"os"
	"strings"
	"testing"
)

func agentPath(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestABoxAgentServesItsScopeFromInsideTheBox(t *testing.T) {
	needBwrap(t, NetEgress)
	st, err := bwrapDriver{}.Start(t.Context(), Spec{Kind: KindBwrap, Env: []string{"PATH=/usr/bin:/bin"}}, agentPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { st.Kill(); st.Wait(); st.Release() }()
	r, err := Connect(t.Context(), st.Link)
	if err != nil {
		t.Fatalf("%v\n%s", err, st.Stderr())
	}
	defer r.Close()
	home, _ := os.UserHomeDir()
	var out syncBuf
	p, err := r.Exec(t.Context(), ExecSpec{Argv: []string{"sh", "-c", "echo pid=$$; ls -A " + home + " | wc -l"}, Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := p.Wait(); st.Code != 0 {
		t.Fatalf("%+v", st)
	}
	if !strings.Contains(out.String(), "pid=") || strings.TrimSpace(strings.Split(out.String(), "\n")[1]) != "0" {
		t.Errorf("%q", out.String())
	}
}
