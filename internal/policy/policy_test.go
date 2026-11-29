package policy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hsouf/shipgate/internal/change/changetest"
	"github.com/hsouf/shipgate/internal/gittufx"
)

// fakeTool emulates the gittuf commands init uses, with their side effects
// on refs, as observed with gittuf v0.18.
type fakeTool struct {
	e             *changetest.Env
	me            changetest.Person
	people        []changetest.Person
	rootThreshold int
	signers       map[string]bool
	verifyErr     error
	calls         []string
}

func (f *fakeTool) Run(_ context.Context, args ...string) error {
	f.calls = append(f.calls, strings.Join(args, " "))
	cmd := args[0]
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		cmd += " " + args[1]
	}
	if args[0] == "verify-ref" {
		cmd = "verify-ref"
	}
	switch cmd {
	case "trust init", "trust sign":
		f.signers[f.me.FP()] = true
	case "trust update-root-threshold":
		f.rootThreshold, _ = strconv.Atoi(flag(args, "--threshold"))
	case "policy stage":
		f.e.AdvanceRef(gittufx.PolicyStagingRef, "staging")
	case "rsl record":
		ref := args[len(args)-1]
		f.e.RecordRSL(f.me, ref, f.e.Run("rev-parse", ref))
	case "attest authorize":
		target := args[len(args)-1]
		tree := f.e.Run("rev-parse", flag(args, "--from-ref")+"^{tree}")
		f.e.WriteApproval(target, zeroID, tree, f.me)
	case "attest apply":
		f.e.AppendRSL("attestations")
	case "policy apply":
		if len(f.signers) < f.rootThreshold {
			return errors.New("verifier's key and threshold constraints not met")
		}
		f.e.Run("update-ref", gittufx.PolicyRef, f.e.Run("rev-parse", gittufx.PolicyStagingRef))
	case "verify-ref":
		return f.verifyErr
	}
	return nil
}

func (f *fakeTool) Output(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if strings.Join(args, " ") == "trust inspect-root" {
		ids := []string{}
		for _, p := range f.people {
			ids = append(ids, p.FP())
		}
		return json.Marshal(map[string]any{"roles": map[string]any{
			"root": map[string]any{"principalIDs": ids, "threshold": f.rootThreshold},
		}})
	}
	return []byte("Rule protect-main:\n    Required valid signatures: 2"), nil
}

func flag(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

type fixture struct {
	t                 *testing.T
	e                 *changetest.Env
	alice, bob, carol changetest.Person
	tool              *fakeTool
}

func setup(t *testing.T) *fixture {
	alice := changetest.NewPerson(t, "alice")
	bob := changetest.NewPerson(t, "bob")
	carol := changetest.NewPerson(t, "carol")
	e := changetest.New(t, alice)
	tool := &fakeTool{e: e, people: []changetest.Person{alice, bob, carol}, signers: map[string]bool{}}
	return &fixture{t: t, e: e, alice: alice, bob: bob, carol: carol, tool: tool}
}

func (f *fixture) env() Env {
	return Env{Git: f.e.Git, Gittuf: f.tool, Verifier: changetest.FakeVerifier{}, Remote: "origin", Out: &f.e.Out}
}

func (f *fixture) as(p changetest.Person) {
	f.e.UseKey(p)
	f.tool.me = p
}

func (f *fixture) people(ps ...changetest.Person) []Person {
	var out []Person
	for _, p := range ps {
		pp, err := ParsePerson(p.Name + "=" + p.KeyPath)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, pp)
	}
	return out
}

func (f *fixture) propose() error {
	f.as(f.alice)
	return Propose(context.Background(), f.env(), ProposeOptions{Branch: "main", People: f.people(f.alice, f.bob, f.carol)})
}

func (f *fixture) originHas(ref string) bool { return f.e.Run("ls-remote", "origin", ref) != "" }

func TestInitThreePeople(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if err := f.propose(); err != nil {
		t.Fatalf("propose: %v\n%s", err, f.e.Out.String())
	}
	if !f.originHas(gittufx.PolicyStagingRef) || !f.originHas(bootstrapRef) || f.originHas(gittufx.PolicyRef) {
		t.Fatal("proposal not pushed as staged-only")
	}
	if !strings.Contains(strings.Join(f.tool.calls, "\n"), "policy add-rule --rule-name protect-main --rule-pattern git:refs/heads/main --threshold 2 --authorize alice --authorize bob --authorize carol") {
		t.Errorf("rule not as expected:\n%s", strings.Join(f.tool.calls, "\n"))
	}

	f.as(f.bob)
	if err := Sign(ctx, f.env(), "main"); err != nil {
		t.Fatalf("sign: %v\n%s", err, f.e.Out.String())
	}
	if !f.originHas(gittufx.AttestationsRef) {
		t.Fatal("bootstrap approval not pushed")
	}

	f.as(f.alice)
	if err := Apply(ctx, f.env(), "main"); err != nil {
		t.Fatalf("apply: %v\n%s", err, f.e.Out.String())
	}
	if !f.originHas(gittufx.PolicyRef) {
		t.Error("policy not pushed")
	}
	if f.originHas(bootstrapRef) {
		t.Error("bootstrap branch left on the remote")
	}
	if !strings.Contains(f.e.Out.String(), "shipgate is active for main") {
		t.Errorf("output:\n%s", f.e.Out.String())
	}
}

func TestProposeRefuses(t *testing.T) {
	soft := filepath.Join(t.TempDir(), "soft.pub")
	os.WriteFile(soft, []byte("ssh-ed25519 "+base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 11}, []byte("ssh-ed25519")...))+" x\n"), 0o600)
	if _, err := ParsePerson("dave=" + soft); err == nil || !strings.Contains(err.Error(), "not a hardware security key") {
		t.Fatalf("software key accepted: %v", err)
	}
	if _, err := ParsePerson("bad id=" + soft); err == nil {
		t.Fatal("invalid person ID accepted")
	}

	for name, tc := range map[string]struct {
		opts func(f *fixture) ProposeOptions
		want string
	}{
		"one person": {func(f *fixture) ProposeOptions {
			return ProposeOptions{Branch: "main", People: f.people(f.alice)}
		}, "at least two people"},
		"proposer not listed": {func(f *fixture) ProposeOptions {
			return ProposeOptions{Branch: "main", People: f.people(f.bob, f.carol)}
		}, "not one of the listed people"},
		"root threshold 1": {func(f *fixture) ProposeOptions {
			return ProposeOptions{Branch: "main", People: f.people(f.alice, f.bob), RootThreshold: 1}
		}, "root-threshold"},
		"approvals 1": {func(f *fixture) ProposeOptions {
			return ProposeOptions{Branch: "main", People: f.people(f.alice, f.bob), Approvals: 1}
		}, "second person"},
		"duplicate": {func(f *fixture) ProposeOptions {
			return ProposeOptions{Branch: "main", People: f.people(f.alice, f.alice)}
		}, "listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			f.as(f.alice)
			err := Propose(context.Background(), f.env(), tc.opts(f))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(f.tool.calls) != 0 {
				t.Error("gittuf ran despite invalid input")
			}
		})
	}
}

func TestProposeRefusesWhenAlreadyProposed(t *testing.T) {
	f := setup(t)
	if err := f.propose(); err != nil {
		t.Fatal(err)
	}
	f.e.Run("branch", "-D", BootstrapBranch)
	if err := f.propose(); err == nil || !strings.Contains(err.Error(), "already has") {
		t.Fatalf("err = %v", err)
	}
}

func TestSignRefusesProposerAndOutsiders(t *testing.T) {
	f := setup(t)
	if err := f.propose(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := Sign(ctx, f.env(), "main"); err == nil || !strings.Contains(err.Error(), "you proposed") {
		t.Fatalf("proposer signing: %v", err)
	}
	f.as(changetest.NewPerson(t, "mallory"))
	if err := Sign(ctx, f.env(), "main"); err == nil || !strings.Contains(err.Error(), "not a root holder") {
		t.Fatalf("outsider signing: %v", err)
	}
	if f.originHas(gittufx.AttestationsRef) {
		t.Error("something was pushed")
	}
}

func TestApplyRefusesWithoutSecondPerson(t *testing.T) {
	f := setup(t)
	if err := f.propose(); err != nil {
		t.Fatal(err)
	}
	err := Apply(context.Background(), f.env(), "main")
	if err == nil || !strings.Contains(err.Error(), "no second person") {
		t.Fatalf("err = %v", err)
	}
	if f.originHas(gittufx.PolicyRef) {
		t.Error("policy applied")
	}
}

func TestApplyRefusesBootstrapApproverAsApplier(t *testing.T) {
	f := setup(t)
	f.propose()
	f.as(f.bob)
	if err := Sign(context.Background(), f.env(), "main"); err != nil {
		t.Fatal(err)
	}
	err := Apply(context.Background(), f.env(), "main")
	if err == nil || !strings.Contains(err.Error(), "approved the initial state yourself") {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyRollsBackOnVerifyFailure(t *testing.T) {
	f := setup(t)
	f.propose()
	f.as(f.bob)
	Sign(context.Background(), f.env(), "main")
	f.as(f.alice)
	before := f.e.Run("rev-parse", gittufx.RSLRef)
	f.tool.verifyErr = errors.New("policy verification failed")
	err := Apply(context.Background(), f.env(), "main")
	if err == nil || !strings.Contains(err.Error(), "local refs restored") {
		t.Fatalf("err = %v", err)
	}
	if f.e.Run("for-each-ref", gittufx.PolicyRef) != "" || f.e.Run("rev-parse", gittufx.RSLRef) != before {
		t.Error("local refs not rolled back")
	}
	if f.originHas(gittufx.PolicyRef) {
		t.Error("policy pushed despite failed verification")
	}
}

func TestApplyRefusesWhenThresholdNotMet(t *testing.T) {
	f := setup(t)
	f.as(f.alice)
	err := Propose(context.Background(), f.env(), ProposeOptions{Branch: "main", People: f.people(f.alice, f.bob, f.carol), RootThreshold: 3})
	if err != nil {
		t.Fatal(err)
	}
	f.as(f.bob)
	Sign(context.Background(), f.env(), "main")
	f.as(f.alice)
	err = Apply(context.Background(), f.env(), "main")
	if err == nil || !strings.Contains(err.Error(), "not enough root holders") {
		t.Fatalf("err = %v", err)
	}
}

func TestApplyRefusesWhenBranchMoved(t *testing.T) {
	f := setup(t)
	f.propose()
	f.as(f.bob)
	Sign(context.Background(), f.env(), "main")
	moved := f.e.Commit(f.alice, []string{f.e.Run("rev-parse", "main")}, map[string]string{"x": "y"}, "sneaky")
	f.e.Push("refs/heads/main", moved)
	f.e.Run("reset", "-q", "--hard", moved)
	f.as(f.alice)
	err := Apply(context.Background(), f.env(), "main")
	if err == nil || !strings.Contains(err.Error(), "moved since the proposal") {
		t.Fatalf("err = %v", err)
	}
}
