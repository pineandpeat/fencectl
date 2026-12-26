package policy

import "testing"

func TestResolve(t *testing.T) {
	for _, c := range []struct {
		action      Action
		ask, shadow bool
		want        Disposition
	}{
		{ActionAllow, false, false, Proceed},
		{ActionConfirm, false, false, Block},
		{ActionConfirm, true, false, RequestApproval},
		{ActionDeny, true, false, Block},
		{ActionDeny, false, true, Observe},
		{Action("unknown"), true, false, Block},
	} {
		if got := Resolve(c.action, c.ask, c.shadow); got != c.want {
			t.Errorf("Resolve(%+v) = %q", c, got)
		}
	}
}
