// Package policy implements `shipgate init` (#8): it bootstraps a gittuf root
// of trust and the default policy for a protected branch.
//
// No single person can turn the gate on. The flow, rehearsed against gittuf
// v0.18 (see docs/design.md):
//
//  1. propose: one root holder stages the root of trust (every listed person
//     is a root and policy key holder, threshold T), the people, and the rule
//     "<branch> needs A distinct people". It also records a bootstrap branch
//     at the branch's current tip so its initial state can be approved.
//  2. sign: each other root holder reviews the staged policy, co-signs it,
//     and approves the branch's initial state (as with shipgate approve).
//  3. apply: once T people have signed, someone other than the bootstrap
//     approver applies the policy and records the branch. gittuf verify-ref
//     must pass before anything is pushed.
//
// Every listed key must be a hardware security key. gittuf runs locally
// (--local-only); shipgate fetches and pushes with plain git, atomically and
// never forced, and rolls back local refs on any failure.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/hsouf/shipgate/internal/change"
	"github.com/hsouf/shipgate/internal/gittufx"
	"github.com/hsouf/shipgate/internal/gitx"
	"github.com/hsouf/shipgate/internal/rslcheck"
	"github.com/hsouf/shipgate/internal/sshsig"
)

// BootstrapBranch holds the protected branch's initial state while it is
// being approved.
const BootstrapBranch = "shipgate-bootstrap"

const bootstrapRef = "refs/heads/" + BootstrapBranch

var zeroID = strings.Repeat("0", 40)

// Tool runs gittuf commands. gittufx.CLI implements it.
type Tool interface {
	Run(ctx context.Context, args ...string) error
	Output(ctx context.Context, args ...string) ([]byte, error)
}

// Env holds what init needs.
type Env struct {
	Git      *gitx.Repo
	Gittuf   Tool
	Verifier change.Verifier
	Remote   string
	Out      io.Writer
}

// Person is someone listed in the policy.
type Person struct {
	ID      string
	KeyPath string // .pub file
	Key     sshsig.PublicKey
}

var personID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ParsePerson parses "id=path/to/key.pub" and requires a security key.
func ParsePerson(spec string) (Person, error) {
	id, path, ok := strings.Cut(spec, "=")
	if !ok || !personID.MatchString(id) || path == "" {
		return Person{}, fmt.Errorf("invalid person %q: want ID=path/to/key.pub", spec)
	}
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return Person{}, err
		}
		path = home + path[1:]
	}
	line, err := os.ReadFile(path)
	if err != nil {
		return Person{}, fmt.Errorf("person %s: %w", id, err)
	}
	key, err := sshsig.ParseAuthorizedKey(line)
	if err != nil {
		return Person{}, fmt.Errorf("person %s: %w", id, err)
	}
	if !sshsig.IsSecurityKeyType(key.Type) {
		return Person{}, fmt.Errorf("person %s: %s is a %s key, not a hardware security key (run shipgate enroll)", id, path, key.Type)
	}
	return Person{ID: id, KeyPath: path, Key: key}, nil
}

// ProposeOptions configures a proposal.
type ProposeOptions struct {
	Branch        string // protected branch, e.g. main
	People        []Person
	RootThreshold int // signatures needed to change the root or policy; default 2
	Approvals     int // distinct people needed to change the branch; default 2
}

// Propose stages the policy and pushes it for co-signing.
func Propose(ctx context.Context, env Env, o ProposeOptions) error {
	branchRef, err := change.BranchRef(o.Branch)
	if err != nil {
		return err
	}
	keyPath, key, err := change.SigningKey(ctx, env.Git)
	if err != nil {
		return err
	}
	me, err := validatePeople(o.People, key.Fingerprint())
	if err != nil {
		return err
	}
	n := len(o.People)
	if o.RootThreshold == 0 {
		o.RootThreshold = 2
	}
	if o.Approvals == 0 {
		o.Approvals = 2
	}
	if o.RootThreshold < 2 || o.RootThreshold > n {
		return fmt.Errorf("--root-threshold must be between 2 and the number of people (%d): one person must never control the trust root", n)
	}
	if o.Approvals < 2 || o.Approvals > n {
		return fmt.Errorf("--approvals must be between 2 and the number of people (%d): every change needs a second person", n)
	}
	if err := requireUninitialized(ctx, env); err != nil {
		return err
	}
	if err := change.FetchBranches(ctx, env.Git, env.Remote, branchRef); err != nil {
		return err
	}
	if v, _ := env.Git.RefValue(ctx, bootstrapRef); v != "" {
		return fmt.Errorf("branch %s already exists locally; delete it first", BootstrapBranch)
	}

	err = withRollback(ctx, env, func() error {
		k := []string{"-k", keyPath}
		cmds := [][]string{append([]string{"trust", "init"}, k...)}
		for _, p := range o.People {
			if p.ID != me.ID {
				cmds = append(cmds, append([]string{"trust", "add-root-key", "--root-key", p.KeyPath}, k...))
			}
		}
		cmds = append(cmds, append([]string{"trust", "update-root-threshold", "--threshold", strconv.Itoa(o.RootThreshold)}, k...))
		for _, p := range o.People {
			cmds = append(cmds, append([]string{"trust", "add-policy-key", "--policy-key", p.KeyPath}, k...))
		}
		cmds = append(cmds,
			append([]string{"trust", "update-policy-threshold", "--threshold", strconv.Itoa(o.RootThreshold)}, k...),
			append([]string{"policy", "init", "--policy-name", "targets"}, k...))
		rule := []string{"policy", "add-rule", "--rule-name", "protect-" + o.Branch,
			"--rule-pattern", "git:" + branchRef, "--threshold", strconv.Itoa(o.Approvals)}
		for _, p := range o.People {
			cmds = append(cmds, append([]string{"policy", "add-person", "--person-ID", p.ID, "--public-key", p.KeyPath}, k...))
			rule = append(rule, "--authorize", p.ID)
		}
		cmds = append(cmds, append(rule, k...), []string{"policy", "stage", "--local-only"})

		fmt.Fprintf(env.Out, "Staging the policy. Touch your security key and enter your PIN when asked (%d times).\n", len(cmds))
		for _, c := range cmds {
			if err := env.Gittuf.Run(ctx, c...); err != nil {
				return err
			}
		}
		tip, err := env.Git.ResolveRef(ctx, branchRef)
		if err != nil {
			return err
		}
		if err := env.Git.SetRef(ctx, bootstrapRef, tip, ""); err != nil {
			return err
		}
		if err := env.Gittuf.Run(ctx, "rsl", "record", "--local-only", bootstrapRef); err != nil {
			return err
		}
		return env.Git.PushAtomic(ctx, env.Remote,
			bootstrapRef+":"+bootstrapRef,
			gittufx.PolicyStagingRef+":"+gittufx.PolicyStagingRef,
			gittufx.RSLRef+":"+gittufx.RSLRef)
	}, "refs/gittuf/", bootstrapRef)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "\nProposed: %d people, %d of them needed to change the root or policy, %d distinct people per change to %s.\n"+
		"Next: %d other root holder(s) run 'shipgate init sign', then you run 'shipgate init apply'.\n",
		n, o.RootThreshold, o.Approvals, o.Branch, o.RootThreshold-1)
	return nil
}

func validatePeople(people []Person, myFP string) (Person, error) {
	if len(people) < 2 {
		return Person{}, errors.New("list at least two people with --person ID=key.pub; one person can't approve their own changes")
	}
	ids, fps := map[string]bool{}, map[string]bool{}
	var me Person
	for _, p := range people {
		fp := p.Key.Fingerprint()
		if ids[p.ID] || fps[fp] {
			return Person{}, fmt.Errorf("person %s is listed twice (same ID or same key)", p.ID)
		}
		ids[p.ID], fps[fp] = true, true
		if fp == myFP {
			me = p
		}
	}
	if me.ID == "" {
		return Person{}, errors.New("your signing key (user.signingkey) is not one of the listed people; the proposer must be a root holder")
	}
	return me, nil
}

func requireUninitialized(ctx context.Context, env Env) error {
	out, err := env.Git.Output(ctx, "ls-remote", env.Remote, gittufx.PolicyRef, gittufx.PolicyStagingRef)
	if err != nil {
		return err
	}
	if out != "" {
		return fmt.Errorf("%s already has a gittuf policy or a pending proposal; use 'shipgate init sign' or 'shipgate init apply'", env.Remote)
	}
	if v, _ := env.Git.RefValue(ctx, gittufx.PolicyRef); v != "" {
		return errors.New("this clone already has a gittuf policy (refs/gittuf/policy)")
	}
	return nil
}

// withRollback runs fn and restores refs under prefixes if it fails.
func withRollback(ctx context.Context, env Env, fn func() error, prefixes ...string) error {
	snap, err := env.Git.Snapshot(ctx, prefixes...)
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		if rerr := env.Git.Restore(ctx, snap, prefixes...); rerr != nil {
			return fmt.Errorf("%w (rolling back local refs also failed: %v)", err, rerr)
		}
		return fmt.Errorf("%w (nothing was pushed; local refs restored)", err)
	}
	return nil
}

// fetchProposal fetches gittuf metadata and the branches without forcing.
func fetchProposal(ctx context.Context, env Env, branchRef string) error {
	if err := env.Git.Fetch(ctx, env.Remote, "refs/gittuf/*:refs/gittuf/*"); err != nil {
		return fmt.Errorf("fetching gittuf metadata (local refs/gittuf diverged from %s?): %w", env.Remote, err)
	}
	if v, _ := env.Git.RefValue(ctx, gittufx.PolicyStagingRef); v == "" {
		return fmt.Errorf("no policy proposal on %s; run 'shipgate init propose' first", env.Remote)
	}
	return change.FetchBranches(ctx, env.Git, env.Remote, branchRef, bootstrapRef)
}

type rootMetadata struct {
	Roles map[string]struct {
		PrincipalIDs []string `json:"principalIDs"`
		Threshold    int      `json:"threshold"`
	} `json:"roles"`
}

func (r rootMetadata) holds(role, fp string) bool {
	for _, id := range r.Roles[role].PrincipalIDs {
		if id == fp {
			return true
		}
	}
	return false
}

// proposer returns the key that recorded the bootstrap branch.
func proposer(ctx context.Context, env Env) (string, error) {
	l, err := rslcheck.ReadLog(ctx, env.Git)
	if err != nil {
		return "", err
	}
	entries := l.ForRef(bootstrapRef)
	if len(entries) == 0 {
		return "", errors.New("the proposal has no RSL entry for the bootstrap branch; re-run 'shipgate init propose'")
	}
	s, err := change.VerifyCommit(ctx, change.Env{Git: env.Git, Verifier: env.Verifier}, entries[0].ID)
	if err != nil {
		return "", fmt.Errorf("bootstrap RSL entry: %w", err)
	}
	return s.Fingerprint, nil
}

// bootstrapChange is the approval target for the branch's initial state:
// from nothing (no RSL entry yet) to the bootstrap tree.
func bootstrapChange(ctx context.Context, env Env, branchRef string) (*change.Change, error) {
	tree, err := env.Git.Output(ctx, "rev-parse", bootstrapRef+"^{tree}")
	if err != nil {
		return nil, err
	}
	return &change.Change{TargetRef: branchRef, Base: zeroID, Tree: tree}, nil
}

func bootstrapApprovers(ctx context.Context, env Env, c *change.Change, exclude string) ([]string, error) {
	approvers, _, err := change.Approvals(ctx, change.Env{Git: env.Git, Verifier: env.Verifier}, c)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, a := range approvers {
		if a.Fingerprint != exclude {
			out = append(out, a.Fingerprint)
		}
	}
	return out, nil
}

// Sign co-signs the staged policy and approves the bootstrap state.
func Sign(ctx context.Context, env Env, branch string) error {
	branchRef, err := change.BranchRef(branch)
	if err != nil {
		return err
	}
	keyPath, key, err := change.SigningKey(ctx, env.Git)
	if err != nil {
		return err
	}
	me := key.Fingerprint()
	if err := fetchProposal(ctx, env, branchRef); err != nil {
		return err
	}
	if v, _ := env.Git.RefValue(ctx, gittufx.PolicyRef); v != "" {
		return errors.New("the policy is already applied; nothing to sign")
	}
	raw, err := env.Gittuf.Output(ctx, "trust", "inspect-root")
	if err != nil {
		return err
	}
	var root rootMetadata
	if err := json.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("reading proposed root of trust: %w", err)
	}
	if !root.holds("root", me) {
		return fmt.Errorf("your key %s is not a root holder in the proposal", me)
	}
	prop, err := proposer(ctx, env)
	if err != nil {
		return err
	}
	if prop == me {
		return errors.New("you proposed this policy; it needs signatures from the other root holders")
	}
	rules, err := env.Gittuf.Output(ctx, "policy", "list-rules", "--target-ref", "policy-staging")
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "Proposed by key %s\nRoot holders (%d needed to change root or policy):\n", prop, root.Roles["root"].Threshold)
	for _, id := range root.Roles["root"].PrincipalIDs {
		fmt.Fprintf(env.Out, "  %s\n", id)
	}
	fmt.Fprintf(env.Out, "%s\n", strings.TrimSpace(string(rules)))

	c, err := bootstrapChange(ctx, env, branchRef)
	if err != nil {
		return err
	}
	fmt.Fprintf(env.Out, "Initial state of %s: tree %s\n\n", branchRef, c.Tree)

	return withRollback(ctx, env, func() error {
		fmt.Fprintln(env.Out, "Touch your security key and enter your PIN when asked.")
		k := []string{"-k", keyPath}
		for _, cmd := range [][]string{
			append([]string{"trust", "sign"}, k...),
			append([]string{"policy", "sign", "--policy-name", "targets"}, k...),
			{"policy", "stage", "--local-only"},
		} {
			if err := env.Gittuf.Run(ctx, cmd...); err != nil {
				return err
			}
		}
		others, err := bootstrapApprovers(ctx, env, c, prop)
		if err != nil {
			return err
		}
		if len(others) == 0 {
			if err := env.Gittuf.Run(ctx, "attest", "authorize", "--signing-key", keyPath, "--from-ref", bootstrapRef, branchRef); err != nil {
				return err
			}
			got, err := bootstrapApprovers(ctx, env, c, prop)
			if err != nil {
				return err
			}
			if !contains(got, me) {
				return fmt.Errorf("gittuf did not record your approval for tree %.12s", c.Tree)
			}
			if err := env.Gittuf.Run(ctx, "attest", "apply", "--local-only"); err != nil {
				return err
			}
		}
		refs := []string{gittufx.PolicyStagingRef, gittufx.RSLRef}
		if v, _ := env.Git.RefValue(ctx, gittufx.AttestationsRef); v != "" {
			refs = append(refs, gittufx.AttestationsRef)
		}
		specs := make([]string, len(refs))
		for i, r := range refs {
			specs[i] = r + ":" + r
		}
		if err := env.Git.PushAtomic(ctx, env.Remote, specs...); err != nil {
			return fmt.Errorf("pushing signatures (someone else may have signed at the same time; re-run): %w", err)
		}
		fmt.Fprintf(env.Out, "Signed. Once %d root holders have signed, the proposer runs 'shipgate init apply'.\n", root.Roles["root"].Threshold)
		return nil
	}, "refs/gittuf/")
}

// Apply activates the policy once enough people have signed.
func Apply(ctx context.Context, env Env, branch string) error {
	branchRef, err := change.BranchRef(branch)
	if err != nil {
		return err
	}
	_, key, err := change.SigningKey(ctx, env.Git)
	if err != nil {
		return err
	}
	me := key.Fingerprint()
	if err := fetchProposal(ctx, env, branchRef); err != nil {
		return err
	}
	if v, _ := env.Git.RefValue(ctx, gittufx.PolicyRef); v != "" {
		return errors.New("the policy is already applied")
	}
	tip, err := env.Git.ResolveRef(ctx, branchRef)
	if err != nil {
		return err
	}
	boot, err := env.Git.ResolveRef(ctx, bootstrapRef)
	if err != nil {
		return err
	}
	if tip != boot {
		return fmt.Errorf("%s moved since the proposal (%.12s, approved %.12s); push %s's approved state back or start over", branchRef, tip, boot, branch)
	}
	prop, err := proposer(ctx, env)
	if err != nil {
		return err
	}
	c, err := bootstrapChange(ctx, env, branchRef)
	if err != nil {
		return err
	}
	approvers, err := bootstrapApprovers(ctx, env, c, prop)
	if err != nil {
		return err
	}
	var independent []string
	for _, a := range approvers {
		if a != me {
			independent = append(independent, a)
		}
	}
	if len(independent) == 0 {
		if len(approvers) > 0 {
			return errors.New("you approved the initial state yourself; someone else (usually the proposer) must run apply")
		}
		return errors.New("no second person has approved the initial state yet; ask a root holder to run 'shipgate init sign'")
	}

	err = withRollback(ctx, env, func() error {
		fmt.Fprintln(env.Out, "Touch your security key and enter your PIN when asked.")
		if err := env.Gittuf.Run(ctx, "policy", "apply", "--local-only"); err != nil {
			return fmt.Errorf("applying policy (not enough root holders signed yet?): %w", err)
		}
		if err := env.Gittuf.Run(ctx, "rsl", "record", "--local-only", branchRef); err != nil {
			return err
		}
		if err := env.Gittuf.Run(ctx, "verify-ref", branchRef); err != nil {
			return fmt.Errorf("gittuf verify-ref %s failed after applying: %w", branch, err)
		}
		specs := []string{}
		for _, r := range []string{gittufx.PolicyRef, gittufx.PolicyStagingRef, gittufx.RSLRef, gittufx.AttestationsRef} {
			if v, _ := env.Git.RefValue(ctx, r); v != "" {
				specs = append(specs, r+":"+r)
			}
		}
		return env.Git.PushAtomic(ctx, env.Remote, specs...)
	}, "refs/gittuf/")
	if err != nil {
		return err
	}
	if err := CleanupBootstrap(ctx, env); err != nil {
		fmt.Fprintf(env.Out, "warning: could not delete branch %s: %v\n", BootstrapBranch, err)
	}
	fmt.Fprintf(env.Out, "\nshipgate is active for %s. From now on: shipgate approve / shipgate merge.\n", branch)
	return nil
}

// CleanupBootstrap deletes the bootstrap branch locally and on the remote.
// Failures are reported but harmless.
func CleanupBootstrap(ctx context.Context, env Env) error {
	_, err := env.Git.Output(ctx, "push", "--quiet", env.Remote, "--delete", bootstrapRef)
	if v, _ := env.Git.RefValue(ctx, bootstrapRef); v != "" {
		if derr := env.Git.SetRef(ctx, bootstrapRef, "", v); derr != nil && err == nil {
			err = derr
		}
	}
	return err
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
